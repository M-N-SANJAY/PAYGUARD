package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// FileJournalStore is a configurable, crash-resilient append-only NDJSON evidence journal
// (e.g. `audit/payguard_evidence.ndjson`).
//
// SECURITY & IMMUTABILITY LIMITATION (explicitly documented):
// A normal OS file is NOT immutable merely because records are appended. An attacker with
// filesystem write access can alter or rewrite history. Per-record SHA-256 digests and
// per-attempt RFC 8785 event hash chains detect accidental corruption, truncated writes, and
// partial tampering. Strong tamper resistance requires external signed checkpoints or WORM storage.
type FileJournalStore struct {
	mu        sync.RWMutex
	path      string
	snapshots map[string]JournalSnapshotRecord // key: attempt_id
	byPermit  map[string]string                // permit_id -> attempt_id
	byTx      map[string]string                // tx_id -> attempt_id
	events    map[string][]LifecycleEvent      // attempt_id -> ordered events
	dedup     map[string]struct{}              // attempt_id + "\x00" + dedup_key
}

type journalFrame struct {
	RecordType   string          `json:"record_type"`
	RecordSHA256 string          `json:"record_sha256"`
	Data         json.RawMessage `json:"data"`
}

// JournalSnapshotRecord is stored in the append-only journal for each authorization attempt.
type JournalSnapshotRecord struct {
	BundleID                string              `json:"bundle_id"`
	AttemptID               string              `json:"attempt_id"`
	TxID                    string              `json:"tx_id"`
	PermitID                *string             `json:"permit_id,omitempty"`
	OwnerUserID             string              `json:"owner_user_id"`
	MissionID               string              `json:"mission_id"`
	MissionVersion          uint64              `json:"mission_version"`
	AgentID                 string              `json:"agent_id"`
	MerchantID              string              `json:"merchant_id"`
	PayeeID                 string              `json:"payee_id"`
	Currency                string              `json:"currency"`
	AmountMinor             uint64              `json:"amount_minor"`
	Quantity                uint32              `json:"quantity"`
	Decision                string              `json:"decision"`
	AttemptState            string              `json:"attempt_state"`
	PermitState             *string             `json:"permit_state,omitempty"`
	ReasonCodes             []string            `json:"reason_codes"`
	CheckoutHash            string              `json:"checkout_hash"`
	AgentRegistrationStatus string              `json:"agent_registration_status,omitempty"`
	AgentAuthorityActive    bool                `json:"agent_authority_active"`
	CapabilityGrant         *CapabilitySnapshot `json:"capability_grant,omitempty"`
	RustSnapshotRaw         json.RawMessage     `json:"rust_snapshot,omitempty"`
	CreatedAt               time.Time           `json:"created_at"`
}

type journalEventRecord struct {
	AttemptID string         `json:"attempt_id"`
	DedupKey  string         `json:"dedup_key"`
	Event     LifecycleEvent `json:"event"`
}

// OpenFileJournalStore opens or creates the NDJSON evidence journal and strictly validates
// every existing record, checksum, framing newline, and per-attempt event hash chain.
func OpenFileJournalStore(path string) (*FileJournalStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("evidence journal path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create journal directory: %w", err)
	}
	store := &FileJournalStore{
		path:      path,
		snapshots: make(map[string]JournalSnapshotRecord),
		byPermit:  make(map[string]string),
		byTx:      make(map[string]string),
		events:    make(map[string][]LifecycleEvent),
		dedup:     make(map[string]struct{}),
	}
	if err := store.loadLocked(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *FileJournalStore) Path() string { return s.path }

func (s *FileJournalStore) loadLocked() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		return fmt.Errorf("%w: journal file %q ends with an incomplete (unterminated) record", ErrTruncatedRecord, s.path)
	}

	lines := bytes.Split(raw[:len(raw)-1], []byte("\n"))
	for i, line := range lines {
		lineNum := i + 1
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var frame journalFrame
		if err := json.Unmarshal(trimmed, &frame); err != nil {
			if i == len(lines)-1 {
				return fmt.Errorf("%w: trailing line %d invalid JSON: %v", ErrTruncatedRecord, lineNum, err)
			}
			return fmt.Errorf("%w: journal line %d corrupt JSON: %v", ErrIntegrityCorrupted, lineNum, err)
		}
		canonData, err := RFC8785MarshalRaw(frame.Data)
		if err != nil {
			return fmt.Errorf("%w: journal line %d canonicalize failed: %v", ErrIntegrityCorrupted, lineNum, err)
		}
		sum := sha256.Sum256(canonData)
		if hex.EncodeToString(sum[:]) != frame.RecordSHA256 {
			return fmt.Errorf("%w: journal line %d record_sha256 mismatch", ErrIntegrityCorrupted, lineNum)
		}

		switch frame.RecordType {
		case "SNAPSHOT":
			var rec JournalSnapshotRecord
			if err := json.Unmarshal(frame.Data, &rec); err != nil {
				return fmt.Errorf("%w: journal line %d invalid SNAPSHOT: %v", ErrIntegrityCorrupted, lineNum, err)
			}
			s.snapshots[rec.AttemptID] = rec
			s.byTx[rec.TxID] = rec.AttemptID
			if rec.PermitID != nil && *rec.PermitID != "" {
				s.byPermit[*rec.PermitID] = rec.AttemptID
			}
		case "EVENT":
			var evRec journalEventRecord
			dec := json.NewDecoder(bytes.NewReader(frame.Data))
			dec.UseNumber()
			if err := dec.Decode(&evRec); err != nil {
				return fmt.Errorf("%w: journal line %d invalid EVENT: %v", ErrIntegrityCorrupted, lineNum, err)
			}
			dk := evRec.AttemptID + "\x00" + evRec.DedupKey
			if _, dup := s.dedup[dk]; dup {
				return fmt.Errorf("%w: duplicate dedup_key at journal line %d", ErrIntegrityCorrupted, lineNum)
			}
			s.dedup[dk] = struct{}{}
			s.events[evRec.AttemptID] = append(s.events[evRec.AttemptID], evRec.Event)
			if evRec.Event.PermitID != nil && *evRec.Event.PermitID != "" {
				s.byPermit[*evRec.Event.PermitID] = evRec.AttemptID
			}
		default:
			return fmt.Errorf("%w: unknown record_type %q at line %d", ErrIntegrityCorrupted, frame.RecordType, lineNum)
		}
	}

	// Verify per-attempt event hash chain integrity on restart.
	for attemptID, evs := range s.events {
		if _, err := VerifyEventChain(evs); err != nil {
			return fmt.Errorf("%w: attempt %s chain broken on reload: %v", ErrIntegrityCorrupted, attemptID, err)
		}
	}
	return nil
}

func (s *FileJournalStore) appendFrameLocked(recordType string, dataObj any) error {
	rawData, err := json.Marshal(dataObj)
	if err != nil {
		return err
	}
	canonData, err := RFC8785MarshalRaw(rawData)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonData)
	frame := journalFrame{
		RecordType:   recordType,
		RecordSHA256: hex.EncodeToString(sum[:]),
		Data:         json.RawMessage(canonData),
	}
	line, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open evidence journal for append: %w", err)
	}
	defer f.Close()
	if n, err := f.Write(line); err != nil {
		return fmt.Errorf("write evidence journal: %w", err)
	} else if n != len(line) {
		return fmt.Errorf("short write to evidence journal: wrote %d of %d bytes", n, len(line))
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync evidence journal: %w", err)
	}
	return nil
}

// SaveSnapshot durably appends an authorization-time evidence snapshot.
func (s *FileJournalStore) SaveSnapshot(rec JournalSnapshotRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.snapshots[rec.AttemptID]; exists {
		return nil // idempotent for same attempt_id
	}
	if err := s.appendFrameLocked("SNAPSHOT", rec); err != nil {
		return err
	}
	s.snapshots[rec.AttemptID] = rec
	s.byTx[rec.TxID] = rec.AttemptID
	if rec.PermitID != nil && *rec.PermitID != "" {
		s.byPermit[*rec.PermitID] = rec.AttemptID
	}
	return nil
}

// AppendEvent durably appends a hash-chained lifecycle event with strict deduplication.
// Returns (event, inserted, err). When inserted is false, the duplicate dedupKey was ignored.
func (s *FileJournalStore) AppendEvent(attemptID, txID string, permitID *string, dedupKey, eventID, eventType, source string, occurredAt, recordedAt time.Time, payload map[string]any) (LifecycleEvent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dk := attemptID + "\x00" + dedupKey
	if _, exists := s.dedup[dk]; exists {
		return LifecycleEvent{}, false, nil
	}

	existing := s.events[attemptID]
	seqNo := int64(len(existing) + 1)
	prevHash := GenesisEventHashHex
	if len(existing) > 0 {
		prevHash = existing[len(existing)-1].EventHash
	}
	if payload == nil {
		payload = map[string]any{}
	}

	ev := LifecycleEvent{
		EventID:        eventID,
		PermitID:       permitID,
		TxID:           txID,
		SequenceNumber: seqNo,
		EventType:      eventType,
		OccurredAt:     occurredAt.UTC().Format(time.RFC3339),
		RecordedAt:     recordedAt.UTC().Format(time.RFC3339),
		EventSource:    source,
		Payload:        payload,
		PrevEventHash:  prevHash,
	}
	_, hashHex, err := ComputeEventHash(ev)
	if err != nil {
		return LifecycleEvent{}, false, err
	}
	ev.EventHash = hashHex

	if err := s.appendFrameLocked("EVENT", journalEventRecord{
		AttemptID: attemptID,
		DedupKey:  dedupKey,
		Event:     ev,
	}); err != nil {
		return LifecycleEvent{}, false, err
	}

	s.dedup[dk] = struct{}{}
	s.events[attemptID] = append(s.events[attemptID], ev)
	if permitID != nil && *permitID != "" {
		s.byPermit[*permitID] = attemptID
	}
	return ev, true, nil
}

// GetByPermitOrTx retrieves a verified AttemptStateMeta (snapshot + chained events) by permit_id or tx_id.
func (s *FileJournalStore) GetByPermitOrTx(id string) (*AttemptStateMeta, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	attemptID, ok := s.byPermit[id]
	if !ok {
		attemptID, ok = s.byTx[id]
	}
	if !ok {
		return nil, false, nil
	}
	snap, ok := s.snapshots[attemptID]
	if !ok {
		return nil, false, nil
	}
	evs := make([]LifecycleEvent, len(s.events[attemptID]))
	copy(evs, s.events[attemptID])
	if _, err := VerifyEventChain(evs); err != nil {
		return nil, true, err
	}
	return buildMetaFromJournal(snap, evs), true, nil
}

// ListForOwner returns all verified records owned by the specified user matching the filter.
func (s *FileJournalStore) ListForOwner(filter ExportFilter) ([]AttemptStateMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	txSet := make(map[string]struct{}, len(filter.TxIDs))
	for _, id := range filter.TxIDs {
		if t := strings.TrimSpace(id); t != "" {
			txSet[t] = struct{}{}
		}
	}

	var out []AttemptStateMeta
	for attemptID, snap := range s.snapshots {
		if snap.OwnerUserID != filter.OwnerUserID {
			continue
		}
		if filter.PermitID != "" && (snap.PermitID == nil || *snap.PermitID != filter.PermitID) {
			continue
		}
		if filter.TxID != "" && snap.TxID != filter.TxID {
			continue
		}
		if len(txSet) > 0 {
			if _, ok := txSet[snap.TxID]; !ok {
				continue
			}
		}
		if filter.From != nil && snap.CreatedAt.Before(*filter.From) {
			continue
		}
		if filter.To != nil && snap.CreatedAt.After(*filter.To) {
			continue
		}
		if filter.Merchant != "" && !strings.EqualFold(snap.MerchantID, filter.Merchant) {
			continue
		}
		if filter.Assistant != "" && !strings.EqualFold(snap.AgentID, filter.Assistant) {
			continue
		}
		if filter.Search != "" {
			q := strings.ToLower(filter.Search)
			pStr := ""
			if snap.PermitID != nil {
				pStr = *snap.PermitID
			}
			if !strings.Contains(strings.ToLower(snap.TxID), q) &&
				!strings.Contains(strings.ToLower(snap.MerchantID), q) &&
				!strings.Contains(strings.ToLower(pStr), q) {
				continue
			}
		}

		evs := make([]LifecycleEvent, len(s.events[attemptID]))
		copy(evs, s.events[attemptID])
		if _, err := VerifyEventChain(evs); err != nil {
			return nil, err
		}
		out = append(out, *buildMetaFromJournal(snap, evs))
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func buildMetaFromJournal(snap JournalSnapshotRecord, evs []LifecycleEvent) *AttemptStateMeta {
	updatedAt := snap.CreatedAt
	attemptState := snap.AttemptState
	permitState := snap.PermitState
	var provRef, capRef, provCode *string
	for _, ev := range evs {
		if ts, err := time.Parse(time.RFC3339, ev.OccurredAt); err == nil && ts.After(updatedAt) {
			updatedAt = ts
		}
		if ev.Payload != nil {
			if st, ok := ev.Payload["attempt_state"].(string); ok && st != "" {
				attemptState = st
			}
			if ps, ok := ev.Payload["permit_state"].(string); ok && ps != "" {
				p := ps
				permitState = &p
			}
			if pr, ok := ev.Payload["provider_ref"].(string); ok && pr != "" {
				p := pr
				provRef = &p
			}
			if cr, ok := ev.Payload["capture_ref"].(string); ok && cr != "" {
				c := cr
				capRef = &c
			}
			if pc, ok := ev.Payload["provider_code"].(string); ok && pc != "" {
				c := pc
				provCode = &c
			}
		}
	}
	return &AttemptStateMeta{
		BundleID:                snap.BundleID,
		AttemptID:               snap.AttemptID,
		TxID:                    snap.TxID,
		PermitID:                snap.PermitID,
		OwnerUserID:             snap.OwnerUserID,
		MissionID:               snap.MissionID,
		MissionVersion:          snap.MissionVersion,
		AgentID:                 snap.AgentID,
		MerchantID:              snap.MerchantID,
		PayeeID:                 snap.PayeeID,
		Currency:                snap.Currency,
		AmountMinor:             snap.AmountMinor,
		Quantity:                snap.Quantity,
		Decision:                snap.Decision,
		AttemptState:            attemptState,
		PermitState:             permitState,
		ReasonCodes:             snap.ReasonCodes,
		CheckoutHash:            snap.CheckoutHash,
		ProviderRef:             provRef,
		CaptureRef:              capRef,
		ProviderCode:            provCode,
		CreatedAt:               snap.CreatedAt,
		UpdatedAt:               updatedAt,
		AgentRegistrationStatus: snap.AgentRegistrationStatus,
		AgentAuthorityActive:    snap.AgentAuthorityActive,
		CapabilityGrant:         snap.CapabilityGrant,
		RustSnapshotRaw:         snap.RustSnapshotRaw,
		Events:                  evs,
	}
}
