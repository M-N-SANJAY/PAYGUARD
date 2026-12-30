package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/evidence"
)

var safeFilenameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func sanitizeFilenamePart(s string) string {
	clean := safeFilenameRe.ReplaceAllString(strings.TrimSpace(s), "_")
	if clean == "" {
		return "UNKNOWN"
	}
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

func parseDateBound(raw string, endOfDay bool) (*time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		u := t.UTC()
		return &u, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		u := t.UTC()
		if endOfDay {
			u = u.Add(24*time.Hour - time.Nanosecond)
		}
		return &u, nil
	}
	return nil, fmt.Errorf("invalid date %q (expected YYYY-MM-DD or RFC 3339 UTC)", s)
}

func summarizeCompleteness(bundles []*evidence.Bundle) (status string, missingCats []string, signingStatus string) {
	status = evidence.CompletenessComplete
	signingStatus = evidence.SigningStatusHashOnly
	seenMissing := make(map[string]struct{})
	hasPartial := false
	hasPending := false

	for _, b := range bundles {
		if b.Integrity.SigningStatus == evidence.SigningStatusEd25519Signed {
			signingStatus = evidence.SigningStatusEd25519Signed
		}
		switch b.Evidence.Completeness.Status {
		case evidence.CompletenessPartial:
			hasPartial = true
		case evidence.CompletenessPending:
			hasPending = true
		}
		for _, m := range b.Evidence.Completeness.MissingArtifacts {
			if _, ok := seenMissing[m.Category]; !ok {
				seenMissing[m.Category] = struct{}{}
				missingCats = append(missingCats, m.Category)
			}
		}
	}
	sort.Strings(missingCats)
	if hasPartial {
		status = evidence.CompletenessPartial
	} else if hasPending {
		status = evidence.CompletenessPending
	}
	return status, missingCats, signingStatus
}

func (s *Server) setVPEBHeaders(w http.ResponseWriter, format, filename string, recordCount int, compStatus string, missingCats []string, signingStatus string, now time.Time) {
	h := w.Header()
	h.Set("X-Payguard-Evidence-Schema", evidence.SchemaVersion)
	h.Set("X-Payguard-Export-Format", format)
	h.Set("X-Payguard-Record-Count", strconv.Itoa(recordCount))
	h.Set("X-Payguard-Completeness-Summary", compStatus)
	if len(missingCats) > 0 {
		h.Set("X-Payguard-Missing-Categories", strings.Join(missingCats, ","))
	}
	h.Set("X-Payguard-Signing-Status", signingStatus)
	h.Set("X-Payguard-Export-Timestamp", now.UTC().Format(time.RFC3339))
	if filename != "" {
		h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}
}

func (s *Server) buildAndVerifyBundle(meta evidence.AttemptStateMeta, now time.Time) (*evidence.Bundle, []byte, error) {
	payload, err := evidence.BuildEvidencePayload(meta)
	if err != nil {
		return nil, nil, err
	}
	bundleID := meta.BundleID
	if bundleID == "" {
		bundleID = "VPEB_" + sanitizeFilenamePart(meta.TxID)
	}
	bundle, err := evidence.BuildAndSealBundle(payload, bundleID, now.UTC(), s.evidenceSigner)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, err
	}
	// Self-verify bundle integrity & event chain strictly before emitting.
	var trustedPub []byte
	if s.evidenceSigner != nil {
		trustedPub = s.evidenceSigner.PublicKey()
	}
	rep, err := evidence.VerifyBundle(raw, trustedPub)
	if err != nil || !rep.Valid {
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %s", evidence.ErrIntegrityCorrupted, strings.Join(rep.Errors, "; "))
	}
	return bundle, raw, nil
}

func (s *Server) serveSingleEvidence(w http.ResponseWriter, r *http.Request, lookupID string) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	if strings.TrimSpace(lookupID) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_ID", "permit_id or tx_id is required")
		return
	}

	var meta evidence.AttemptStateMeta
	var ownerID string
	var found bool

	if s.evidenceStore != nil {
		data, err := s.evidenceStore.GetEvidenceByPermitOrTx(r.Context(), lookupID)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusNotFound, "EVIDENCE_NOT_FOUND", "no payment evidence found for that identifier")
				return
			}
			if errors.Is(err, db.ErrEvidenceSchemaMissing) {
				writeError(w, http.StatusServiceUnavailable, "EVIDENCE_STORE_SCHEMA_MISSING", "PostgreSQL is connected, but VPEB evidence tables/privileges from migration 0006_vpeb_evidence are missing")
				return
			}
			if errors.Is(err, evidence.ErrIntegrityCorrupted) {
				writeError(w, http.StatusConflict, "EVIDENCE_INTEGRITY_CORRUPTED", err.Error())
				return
			}
			writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to retrieve payment evidence")
			return
		}
		ownerID = data.OwnerUserID
		meta = data.Meta
		found = true
	} else if s.evidenceJournal != nil {
		m, ok, err := s.evidenceJournal.GetByPermitOrTx(lookupID)
		if err != nil {
			writeError(w, http.StatusConflict, "EVIDENCE_INTEGRITY_CORRUPTED", err.Error())
			return
		}
		if ok && m != nil {
			ownerID = m.OwnerUserID
			meta = *m
			found = true
		}
	} else {
		writeError(w, http.StatusNotImplemented, "EVIDENCE_STORE_UNCONFIGURED", "no durable evidence store is configured on this gateway")
		return
	}

	if !found {
		writeError(w, http.StatusNotFound, "EVIDENCE_NOT_FOUND", "no payment evidence found for that identifier")
		return
	}
	if ownerID != sess.User.ID {
		writeError(w, http.StatusForbidden, "EVIDENCE_ACCESS_DENIED", "you are not authorized to access evidence for another user's payment")
		return
	}

	now := s.nowFn().UTC()
	bundle, raw, err := s.buildAndVerifyBundle(meta, now)
	if err != nil {
		writeError(w, http.StatusConflict, "EVIDENCE_INTEGRITY_CORRUPTED", err.Error())
		return
	}

	idPart := meta.TxID
	if meta.PermitID != nil && *meta.PermitID != "" {
		idPart = *meta.PermitID
	}
	filename := fmt.Sprintf("PAYGUARD_EVIDENCE_%s.json", sanitizeFilenamePart(idPart))
	compStatus, missingCats, sigStatus := summarizeCompleteness([]*evidence.Bundle{bundle})
	w.Header().Set("Content-Type", "application/json")
	s.setVPEBHeaders(w, "json", filename, 1, compStatus, missingCats, sigStatus, now)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleGetPermitEvidence(w http.ResponseWriter, r *http.Request) {
	s.serveSingleEvidence(w, r, r.PathValue("permit_id"))
}

func (s *Server) handleGetPaymentEvidence(w http.ResponseWriter, r *http.Request) {
	s.serveSingleEvidence(w, r, r.PathValue("tx_id"))
}

func (s *Server) handleExportEvidence(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	if s.evidenceStore == nil && s.evidenceJournal == nil {
		writeError(w, http.StatusNotImplemented, "EVIDENCE_STORE_UNCONFIGURED", "no durable evidence store is configured on this gateway")
		return
	}

	q := r.URL.Query()
	fromT, err := parseDateBound(q.Get("from"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_DATE_RANGE", err.Error())
		return
	}
	toT, err := parseDateBound(q.Get("to"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_DATE_RANGE", err.Error())
		return
	}
	if fromT != nil && toT != nil && fromT.After(*toT) {
		writeError(w, http.StatusBadRequest, "INVALID_DATE_RANGE", "from date must be on or before to date")
		return
	}

	var txIDs []string
	if rawIDs := strings.TrimSpace(q.Get("tx_ids")); rawIDs != "" {
		for _, part := range strings.Split(rawIDs, ",") {
			if t := strings.TrimSpace(part); t != "" {
				txIDs = append(txIDs, t)
			}
		}
	}

	filter := evidence.ExportFilter{
		OwnerUserID: sess.User.ID,
		From:        fromT,
		To:          toT,
		PermitID:    strings.TrimSpace(q.Get("permit_id")),
		TxID:        strings.TrimSpace(q.Get("tx_id")),
		TxIDs:       txIDs,
		Merchant:    strings.TrimSpace(q.Get("merchant")),
		Assistant:   strings.TrimSpace(q.Get("assistant")),
		Outcome:     strings.TrimSpace(q.Get("outcome")),
		Search:      strings.TrimSpace(q.Get("search")),
	}

	var metas []evidence.AttemptStateMeta
	if s.evidenceStore != nil {
		rows, err := s.evidenceStore.ListEvidenceForUser(r.Context(), filter)
		if err != nil {
			if errors.Is(err, db.ErrEvidenceSchemaMissing) {
				writeError(w, http.StatusServiceUnavailable, "EVIDENCE_STORE_SCHEMA_MISSING", "PostgreSQL is connected, but VPEB evidence tables/privileges from migration 0006_vpeb_evidence are missing")
				return
			}
			if errors.Is(err, evidence.ErrIntegrityCorrupted) {
				writeError(w, http.StatusConflict, "EVIDENCE_INTEGRITY_CORRUPTED", err.Error())
				return
			}
			writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to query payment evidence")
			return
		}
		for _, row := range rows {
			metas = append(metas, row.Meta)
		}
	} else {
		rows, err := s.evidenceJournal.ListForOwner(filter)
		if err != nil {
			writeError(w, http.StatusConflict, "EVIDENCE_INTEGRITY_CORRUPTED", err.Error())
			return
		}
		metas = rows
	}

	now := s.nowFn().UTC()
	dryRun := strings.EqualFold(q.Get("dry_run"), "true") || q.Get("dry_run") == "1"
	reqFormat := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if reqFormat != "" && reqFormat != "json" && reqFormat != "ndjson" {
		writeError(w, http.StatusBadRequest, "INVALID_FORMAT", "format must be 'json' or 'ndjson'")
		return
	}

	if len(metas) == 0 {
		if dryRun {
			writeJSON(w, http.StatusOK, map[string]any{
				"schema_version":       evidence.SchemaVersion,
				"record_count":         0,
				"format":               "json",
				"completeness_summary": "COMPLETE",
				"missing_categories":   []string{},
				"signing_status":       evidence.SigningStatusHashOnly,
			})
			return
		}
		w.Header().Set("X-Payguard-Evidence-Schema", evidence.SchemaVersion)
		w.Header().Set("X-Payguard-Record-Count", "0")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	bundles := make([]*evidence.Bundle, 0, len(metas))
	rawLines := make([][]byte, 0, len(metas))
	for _, meta := range metas {
		b, raw, err := s.buildAndVerifyBundle(meta, now)
		if err != nil {
			writeError(w, http.StatusConflict, "EVIDENCE_INTEGRITY_CORRUPTED", err.Error())
			return
		}
		bundles = append(bundles, b)
		rawLines = append(rawLines, raw)
	}

	compStatus, missingCats, sigStatus := summarizeCompleteness(bundles)
	if missingCats == nil {
		missingCats = []string{}
	}

	// Single record -> JSON (unless format=ndjson explicitly requested); multiple -> NDJSON.
	exportFormat := "ndjson"
	if len(bundles) == 1 && reqFormat != "ndjson" {
		exportFormat = "json"
	}

	if dryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version":       evidence.SchemaVersion,
			"record_count":         len(bundles),
			"format":               exportFormat,
			"completeness_summary": compStatus,
			"missing_categories":   missingCats,
			"signing_status":       sigStatus,
		})
		return
	}

	if exportFormat == "json" {
		idPart := metas[0].TxID
		if metas[0].PermitID != nil && *metas[0].PermitID != "" {
			idPart = *metas[0].PermitID
		}
		filename := fmt.Sprintf("PAYGUARD_EVIDENCE_%s.json", sanitizeFilenamePart(idPart))
		w.Header().Set("Content-Type", "application/json")
		s.setVPEBHeaders(w, "json", filename, 1, compStatus, missingCats, sigStatus, now)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawLines[0])
		return
	}

	startLabel := metas[0].CreatedAt.UTC().Format("20060102")
	endLabel := metas[len(metas)-1].CreatedAt.UTC().Format("20060102")
	if fromT != nil {
		startLabel = fromT.UTC().Format("20060102")
	}
	if toT != nil {
		endLabel = toT.UTC().Format("20060102")
	}
	filename := fmt.Sprintf("PAYGUARD_EVIDENCE_%s_%s.ndjson", startLabel, endLabel)

	var buf bytes.Buffer
	for _, line := range rawLines {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	s.setVPEBHeaders(w, "ndjson", filename, len(bundles), compStatus, missingCats, sigStatus, now)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
