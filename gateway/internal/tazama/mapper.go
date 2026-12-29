package tazama

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const PolicyVersion = "payguard-tazama-policy-v1"

// ExternalRiskVerdict matches payguard_core::risk::ExternalRiskVerdict.
const (
	VerdictClear               = "CLEAR"
	VerdictAskUser             = "ASK_USER"
	VerdictBlock               = "BLOCK"
	VerdictUnavailable         = "UNAVAILABLE"
	VerdictTimeout             = "TIMEOUT"
	VerdictMalformed           = "MALFORMED"
	VerdictCorrelationMismatch = "CORRELATION_MISMATCH"
	VerdictReplayed            = "REPLAYED"
	VerdictStale               = "STALE"
	VerdictCircuitOpen         = "CIRCUIT_OPEN"
	VerdictUnknownOutcome      = "UNKNOWN_OUTCOME"
)

// MappedOutcome holds the validated, deterministic PAYGUARD policy mapping of a Tazama CMSRequest.
type MappedOutcome struct {
	Verdict               string
	TazamaEvaluationID    string
	TazamaMsgID           string
	EndToEndID            string
	TenantID              string
	TazamaStatus          string
	TypologyScore         *float64
	AlertThreshold        *float64
	InterdictionThreshold *float64
	ReasonCodes           []string
	Detail                string
	EvidenceDigestHex     string
	EvaluatedAt           time.Time
}

// ValidateAndMapCMSRequest validates an incoming Tazama v4.0.0 CMSRequest envelope against the
// expected PAYGUARD correlation identifiers and maps it deterministically under PolicyVersion.
func ValidateAndMapCMSRequest(raw []byte, expectedMsgID, expectedInstrID, expectedEndToEndID, expectedTenant string, now time.Time, maxAge time.Duration) MappedOutcome {
	sum := sha256.Sum256(raw)
	digestHex := hex.EncodeToString(sum[:])

	fail := func(verdict string, reasonCode, detail string) MappedOutcome {
		return MappedOutcome{
			Verdict:           verdict,
			TazamaMsgID:       expectedMsgID,
			EndToEndID:        expectedEndToEndID,
			TenantID:          expectedTenant,
			ReasonCodes:       []string{reasonCode},
			Detail:            detail,
			EvidenceDigestHex: digestHex,
			EvaluatedAt:       now.UTC(),
		}
	}

	if len(raw) == 0 {
		return fail(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", "empty CMSRequest payload")
	}

	var cms CMSRequest
	if err := json.Unmarshal(raw, &cms); err != nil {
		return fail(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", fmt.Sprintf("invalid CMSRequest JSON: %v", err))
	}

	evalID := strings.TrimSpace(cms.Report.EvaluationID)
	status := strings.TrimSpace(cms.Report.Status)
	if evalID == "" || status == "" || len(cms.Report.TADPResult.TypologyResult) == 0 {
		return fail(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", "missing evaluationID, status, or typologyResult")
	}
	if cms.Transaction == nil {
		return fail(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", "missing transaction in CMSRequest")
	}

	// Validate freshness of Tazama report timestamp.
	evalTS, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(cms.Report.Timestamp))
	if err != nil {
		evalTS, err = time.Parse(time.RFC3339, strings.TrimSpace(cms.Report.Timestamp))
		if err != nil {
			return fail(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", "invalid report.timestamp")
		}
	}
	if maxAge <= 0 {
		maxAge = 30 * time.Second
	}
	age := now.UTC().Sub(evalTS.UTC())
	if age < -5*time.Second || age > maxAge {
		out := fail(VerdictStale, "TAZAMA_STALE_RESULT", fmt.Sprintf("report timestamp outside window (age=%s)", age))
		out.TazamaEvaluationID = evalID
		out.EvaluatedAt = evalTS.UTC()
		return out
	}

	// Validate correlation identifiers inside CMSRequest.transaction (pacs.002 or pacs.008).
	actualTenant := asStr(cms.Transaction["TenantId"])
	if expectedTenant != "" && actualTenant != "" && actualTenant != expectedTenant {
		out := fail(VerdictCorrelationMismatch, "TAZAMA_CORRELATION_MISMATCH",
			fmt.Sprintf("tenant mismatch: expected %q got %q", expectedTenant, actualTenant))
		out.TazamaEvaluationID = evalID
		return out
	}

	var actualMsgID, actualInstrID, actualE2E string
	if p2, ok := cms.Transaction["FIToFIPmtSts"].(map[string]any); ok {
		hdr, _ := p2["GrpHdr"].(map[string]any)
		inf, _ := p2["TxInfAndSts"].(map[string]any)
		actualMsgID = asStr(hdr["MsgId"])
		actualInstrID = asStr(inf["OrgnlInstrId"])
		actualE2E = asStr(inf["OrgnlEndToEndId"])
	} else if p8, ok := cms.Transaction["FIToFICstmrCdtTrf"].(map[string]any); ok {
		hdr, _ := p8["GrpHdr"].(map[string]any)
		tx, _ := p8["CdtTrfTxInf"].(map[string]any)
		pmt, _ := tx["PmtId"].(map[string]any)
		actualMsgID = asStr(hdr["MsgId"])
		actualInstrID = asStr(pmt["InstrId"])
		actualE2E = asStr(pmt["EndToEndId"])
	} else {
		return fail(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", "transaction missing FIToFIPmtSts and FIToFICstmrCdtTrf")
	}

	if actualMsgID != expectedMsgID || actualInstrID != expectedInstrID || actualE2E != expectedEndToEndID {
		out := fail(VerdictCorrelationMismatch, "TAZAMA_CORRELATION_MISMATCH",
			fmt.Sprintf("correlation mismatch: want (%s,%s,%s) got (%s,%s,%s)",
				expectedMsgID, expectedInstrID, expectedEndToEndID,
				actualMsgID, actualInstrID, actualE2E))
		out.TazamaEvaluationID = evalID
		out.TazamaMsgID = actualMsgID
		out.EndToEndID = actualE2E
		return out
	}

	// Deterministic rule/typology inspection.
	var maxScore, alertThr, interdictThr float64
	hasAlertThr := false
	hasInterdictThr := false
	hasRuleErr := false
	hasEFRuPBlock := false
	hasInterdiction := false
	hasReview := false

	for _, tr := range cms.Report.TADPResult.TypologyResult {
		if tr.Result > maxScore {
			maxScore = tr.Result
		}
		if tr.Workflow.AlertThreshold > 0 {
			alertThr = tr.Workflow.AlertThreshold
			hasAlertThr = true
		}
		if tr.Workflow.InterdictionThreshold > 0 {
			interdictThr = tr.Workflow.InterdictionThreshold
			hasInterdictThr = true
		}
		if tr.Workflow.InterdictionThreshold > 0 && tr.Result >= tr.Workflow.InterdictionThreshold {
			hasInterdiction = true
		}
		if tr.Review {
			hasReview = true
		}
		for _, rr := range tr.RuleResults {
			if strings.EqualFold(rr.SubRuleRef, ".err") {
				hasRuleErr = true
			}
			if strings.EqualFold(rr.ID, "EFRuP@4.0.0") &&
				(strings.EqualFold(rr.SubRuleRef, "block") ||
					strings.EqualFold(rr.SubRuleRef, "non-overridable-block") ||
					strings.EqualFold(rr.SubRuleRef, "overridable-block")) {
				hasEFRuPBlock = true
			}
		}
	}

	out := MappedOutcome{
		TazamaEvaluationID: evalID,
		TazamaMsgID:        actualMsgID,
		EndToEndID:         actualE2E,
		TenantID:           actualTenant,
		TazamaStatus:       status,
		TypologyScore:      &maxScore,
		EvidenceDigestHex:  digestHex,
		EvaluatedAt:        evalTS.UTC(),
	}
	if hasAlertThr {
		v := alertThr
		out.AlertThreshold = &v
	}
	if hasInterdictThr {
		v := interdictThr
		out.InterdictionThreshold = &v
	}
	if out.TenantID == "" {
		out.TenantID = DefaultTenantID
	}

	switch {
	case hasRuleErr:
		out.Verdict = VerdictMalformed
		out.ReasonCodes = []string{"TAZAMA_MALFORMED_RESULT"}
		out.Detail = "one or more Tazama rules returned .err; failing closed"
	case hasEFRuPBlock:
		out.Verdict = VerdictBlock
		out.ReasonCodes = []string{"RISK_CHECK_BLOCKED"}
		out.Detail = "Tazama EFRuP reported account/entity block"
	case hasInterdiction:
		out.Verdict = VerdictBlock
		out.ReasonCodes = []string{"RISK_CHECK_BLOCKED"}
		out.Detail = fmt.Sprintf("Tazama typology score %.2f >= interdiction threshold %.2f", maxScore, interdictThr)
	case status == "ALRT" || hasReview || (hasAlertThr && maxScore >= alertThr):
		out.Verdict = VerdictAskUser
		out.ReasonCodes = []string{"RISK_CHECK_ASK_USER"}
		out.Detail = fmt.Sprintf("Tazama elevated risk status=%s score=%.2f", status, maxScore)
	case status == "NALT":
		out.Verdict = VerdictClear
		out.ReasonCodes = []string{}
		out.Detail = fmt.Sprintf("Tazama clear status=NALT score=%.2f", maxScore)
	default:
		out.Verdict = VerdictUnknownOutcome
		out.ReasonCodes = []string{"TAZAMA_MALFORMED_RESULT"}
		out.Detail = fmt.Sprintf("unsupported Tazama status %q", status)
	}
	return out
}
