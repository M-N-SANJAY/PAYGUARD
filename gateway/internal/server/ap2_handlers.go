package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/kynex/gateway/internal/auth"
	"github.com/kynex/gateway/internal/db"
	"github.com/kynex/gateway/internal/lifecycle"
	"github.com/kynex/gateway/internal/provider"
	"github.com/kynex/gateway/internal/worker"
)

// ap2CorrelationDTO carries strictly non-secret correlation metadata from the AP2 commerce flow.
// Raw card PANs, DPANs, cryptograms, CVVs, or bearer tokens are forbidden and rejected.
type ap2CorrelationDTO struct {
	AP2ContextID         string `json:"ap2_context_id,omitempty"`
	AP2TaskID            string `json:"ap2_task_id,omitempty"`
	PaymentCredentialRef string `json:"payment_credential_ref,omitempty"`
	FlowMode             string `json:"flow_mode,omitempty"`
}

func validateAP2Correlation(c *ap2CorrelationDTO) error {
	if c == nil {
		return nil
	}
	fields := []struct {
		name string
		val  string
	}{
		{"ap2_context_id", c.AP2ContextID},
		{"ap2_task_id", c.AP2TaskID},
		{"payment_credential_ref", c.PaymentCredentialRef},
		{"flow_mode", c.FlowMode},
	}
	for _, f := range fields {
		if len(f.val) > 256 {
			return errors.New(f.name + " exceeds maximum length of 256 characters")
		}
	}
	if c.FlowMode != "" && c.FlowMode != "DIRECT" && c.FlowMode != "AUTONOMOUS" {
		return errors.New("flow_mode must be DIRECT or AUTONOMOUS")
	}
	return nil
}

// ap2ExecuteRequestDTO is the authenticated payment-intake contract for Google AP2 flows.
// It intentionally excludes evaluation_unix_ts, decision, permit, hmac_tag_hex, and verified flags.
type ap2ExecuteRequestDTO struct {
	TxID                   string                `json:"tx_id"`
	IdempotencyKey         string                `json:"idempotency_key"`
	ClaimedAgentID         string                `json:"claimed_agent_id,omitempty"`
	MissionID              string                `json:"mission_id"`
	ExpectedMissionVersion uint64                `json:"expected_mission_version"`
	MerchantID             string                `json:"merchant_id"`
	CheckoutDomain         string                `json:"checkout_domain"`
	PayeeID                string                `json:"payee_id"`
	Currency               string                `json:"currency"`
	ExpectedTotalMinor     uint64                `json:"expected_total_minor"`
	LineItems              []worker.LineItem     `json:"line_items"`
	PriceBreakdown         worker.PriceBreakdown `json:"price_breakdown"`
	CheckoutHash           string                `json:"checkout_hash"`
	AP2Bundle              json.RawMessage       `json:"ap2_bundle"`
	AP2Correlation         *ap2CorrelationDTO    `json:"ap2_correlation,omitempty"`
	ApprovalToken          *string               `json:"approval_token,omitempty"`
	ResumePending          bool                  `json:"resume_pending,omitempty"`
	AutoCapture            *bool                 `json:"auto_capture,omitempty"`
	UntrustedAgentContext  *string               `json:"untrusted_agent_context,omitempty"`
}

type ap2ExecuteResponseDTO struct {
	TxID                   string         `json:"tx_id"`
	AttemptID              string         `json:"attempt_id,omitempty"`
	AuthenticatedAgentID   *string        `json:"authenticated_agent_id,omitempty"`
	MissionID              string         `json:"mission_id"`
	MerchantID             string         `json:"merchant_id"`
	PayeeID                string         `json:"payee_id"`
	Currency               string         `json:"currency"`
	ExpectedAmountMinor    uint64         `json:"expected_amount_minor"`
	RequestedAmountMinor   uint64         `json:"requested_amount_minor"`
	Decision               string         `json:"decision"`
	State                  string         `json:"state"`
	ReasonCodes            []string       `json:"reason_codes"`
	AP2Verified            *bool          `json:"ap2_verified,omitempty"`
	PermitIssued           bool           `json:"permit_issued"`
	Permit                 *permitSummary `json:"permit,omitempty"`
	ProviderExecuted       bool           `json:"provider_executed"`
	ProviderRef            string         `json:"provider_ref,omitempty"`
	CaptureRef             string         `json:"capture_ref,omitempty"`
	ProviderCode           string         `json:"provider_code,omitempty"`
	ProviderIdempotencyKey string         `json:"provider_idempotency_key,omitempty"`
	CaptureIdempotencyKey  string         `json:"capture_idempotency_key,omitempty"`
	SettlementStatus       string         `json:"settlement_status"`
	ApprovalRequired       bool           `json:"approval_required,omitempty"`
	ApprovalPath           string         `json:"approval_path,omitempty"`
	IsIdempotentReplay     bool           `json:"is_idempotent_replay"`
}

func (s *Server) handleExecuteAP2Payment(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	rawBody, err := readBoundedBody(w, r, maxRequestBodyBytes)
	if err != nil {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_OR_FORBIDDEN_REQUEST", err.Error())
		return
	}
	authAgentID, _, ok := s.requireAgent(w, r, rawBody)
	if !ok {
		return
	}

	var req ap2ExecuteRequestDTO
	if err := decodeStrictJSONBytes(rawBody, &req); err != nil {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_OR_FORBIDDEN_REQUEST", err.Error())
		return
	}
	if strings.TrimSpace(req.TxID) == "" || strings.TrimSpace(req.IdempotencyKey) == "" || strings.TrimSpace(req.MissionID) == "" {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_AP2_REQUEST", "tx_id, idempotency_key, and mission_id are required")
		return
	}
	if req.ClaimedAgentID != "" && req.ClaimedAgentID != authAgentID {
		writeBlockedError(w, http.StatusForbidden, "AGENT_IDENTITY_SPOOFING", "claimed_agent_id does not match authenticated agent")
		return
	}
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if len(currency) != 3 {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_CURRENCY", "currency must be a 3-letter ISO-4217 code")
		return
	}
	trimmedBundle := bytes.TrimSpace(req.AP2Bundle)
	if len(trimmedBundle) == 0 || bytes.Equal(trimmedBundle, []byte("null")) || trimmedBundle[0] != '{' {
		writeBlockedError(w, http.StatusBadRequest, "AP2_BUNDLE_REQUIRED", "ap2_bundle must be a non-null JSON object containing the signed AP2 artifacts")
		return
	}
	if err := validateAP2Correlation(req.AP2Correlation); err != nil {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_AP2_CORRELATION", err.Error())
		return
	}

	// Enforce capability grant up front (also re-checked inside the locked DB transaction).
	if capErr := s.store.CheckCapability(authAgentID, req.MissionID, auth.CapabilityPaymentsCreate, s.nowFn()); capErr != nil {
		status := http.StatusForbidden
		if capErr.Code == "DATABASE_UNAVAILABLE" {
			status = http.StatusServiceUnavailable
		}
		writeBlockedError(w, status, capErr.Code, capErr.Message)
		return
	}

	autoCapture := true
	if req.AutoCapture != nil {
		autoCapture = *req.AutoCapture
	}

	rustReq := worker.RustAuthorizationRequest{
		TxID:                   req.TxID,
		IdempotencyKey:         req.IdempotencyKey,
		ClaimedAgentID:         authAgentID,
		MissionID:              req.MissionID,
		ExpectedMissionVersion: req.ExpectedMissionVersion,
		MerchantID:             req.MerchantID,
		CheckoutDomain:         req.CheckoutDomain,
		PayeeID:                req.PayeeID,
		Currency:               currency,
		ExpectedTotalPaise:     req.ExpectedTotalMinor,
		LineItems:              req.LineItems,
		PriceBreakdown:         req.PriceBreakdown,
		CheckoutHash:           req.CheckoutHash,
		ApprovalToken:          req.ApprovalToken,
		UntrustedAgentContext:  req.UntrustedAgentContext,
		AP2Bundle:              req.AP2Bundle,
	}

	riskCtx, _, preErr := s.buildRiskContext(r.Context(), authAgentID, rustReq)
	if preErr != nil {
		if errors.Is(preErr, worker.ErrWorkerUnavailable) {
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; failing closed")
			return
		}
		s.logger.Printf("ap2 preflight authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, preErr)
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "authoritative persistence failed; failing closed")
		return
	}

	opts := db.AuthorizeOptions{ResumePending: req.ResumePending}
	var res *db.AuthorizeTxResult
	if riskCtx != nil {
		res, err = pg.AuthorizeWithRustAndRiskOptionsTx(r.Context(), authAgentID, rustReq, riskCtx, opts, s.nowFn(), func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error) {
			return s.worker.EvaluateAuthoritative(input)
		})
	} else {
		res, err = pg.AuthorizeWithRustOptionsTx(r.Context(), authAgentID, rustReq, opts, s.nowFn(), func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error) {
			return s.worker.EvaluateAuthoritative(input)
		})
	}
	if err != nil {
		if errors.Is(err, worker.ErrWorkerUnavailable) {
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; failing closed")
			return
		}
		s.logger.Printf("ap2 durable authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, err)
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "authoritative persistence failed; failing closed")
		return
	}

	// Persist non-secret AP2 correlation metadata into VPEB event chain (idempotently).
	if res.AttemptID != "" && req.AP2Correlation != nil {
		corrPayload := map[string]any{}
		if req.AP2Correlation.AP2ContextID != "" {
			corrPayload["ap2_context_id"] = req.AP2Correlation.AP2ContextID
		}
		if req.AP2Correlation.AP2TaskID != "" {
			corrPayload["ap2_task_id"] = req.AP2Correlation.AP2TaskID
		}
		if req.AP2Correlation.PaymentCredentialRef != "" {
			corrPayload["payment_credential_ref"] = req.AP2Correlation.PaymentCredentialRef
		}
		if req.AP2Correlation.FlowMode != "" {
			corrPayload["flow_mode"] = req.AP2Correlation.FlowMode
		}
		if len(corrPayload) > 0 {
			var pPtr *string
			if res.Output != nil && res.Output.Response.Permit != nil {
				pid := res.Output.Response.Permit.PermitID
				pPtr = &pid
			}
			if corrErr := pg.RecordAP2EvidenceEventTx(
				r.Context(), res.AttemptID, req.TxID, pPtr, req.MissionID, authAgentID,
				"ap2_corr:"+res.AttemptID, "AP2_CORRELATION_RECORDED", "", corrPayload, s.nowFn(),
			); corrErr != nil {
				s.logger.Printf("warning: failed to record AP2 correlation event: tx_id=%s err=%v", req.TxID, corrErr)
			}
		}
	}

	if res.AttemptID != "" && !res.IsReplay {
		s.notifyPaymentUpdated(req.TxID)
	}

	// Handle explicit overrides (capability denied, duplicate/mismatch, cancelled resume, awaiting approval).
	if res.DecisionOverride != "" {
		state := lifecycle.AttemptBlocked
		approvalReq := false
		approvalPath := ""
		if res.DecisionOverride == "ASK_USER" {
			state = lifecycle.AttemptAskUser
			approvalReq = true
			approvalPath = "/decisions/" + req.TxID
		} else if len(res.ReasonOverride) > 0 && res.ReasonOverride[0] == "PAYMENT_CANCELLED_BY_USER" {
			state = lifecycle.AttemptAborted
		}
		writeJSON(w, http.StatusOK, ap2ExecuteResponseDTO{
			TxID:                 req.TxID,
			AttemptID:            res.AttemptID,
			AuthenticatedAgentID: &authAgentID,
			MissionID:            req.MissionID,
			MerchantID:           req.MerchantID,
			PayeeID:              req.PayeeID,
			Currency:             currency,
			ExpectedAmountMinor:  req.ExpectedTotalMinor,
			RequestedAmountMinor: req.PriceBreakdown.FinalPayablePaise,
			Decision:             res.DecisionOverride,
			State:                state,
			ReasonCodes:          res.ReasonOverride,
			PermitIssued:         false,
			ProviderExecuted:     false,
			SettlementStatus:     "NOT_SETTLED",
			ApprovalRequired:     approvalReq,
			ApprovalPath:         approvalPath,
			IsIdempotentReplay:   res.IsReplay,
		})
		return
	}

	// Handle idempotent replay cleanly: NEVER dispatch a second time to the mock provider.
	if res.IsReplay {
		att, attErr := pg.GetPaymentAttemptByTxID(r.Context(), req.TxID)
		if attErr != nil {
			if len(res.ReplayResponse) > 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(res.ReplayResponse)
				return
			}
			writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to retrieve replayed payment attempt")
			return
		}
		var pSum *permitSummary
		if att.PermitID != nil && *att.PermitID != "" {
			pSum = &permitSummary{
				PermitID:              *att.PermitID,
				TxID:                  att.TxID,
				MissionID:             att.MissionID,
				MissionVersion:        att.MissionVersion,
				AgentID:               att.AgentID,
				MerchantID:            att.MerchantID,
				PayeeID:               att.PayeeID,
				AuthorizedAmountPaise: uint64(att.AmountPaise),
				Currency:              att.Currency,
				CheckoutHash:          att.CheckoutHash,
				Status:                ptrOrEmpty(att.PermitState),
			}
		}
		settlement := "NOT_SETTLED"
		if att.State == lifecycle.AttemptSucceeded {
			settlement = "CAPTURED"
		} else if att.State == lifecycle.AttemptProviderAuthorized {
			settlement = "AUTHORIZED_AT_PROVIDER_NOT_CAPTURED"
		}
		var expMinor uint64 = req.ExpectedTotalMinor
		if att.QuotedAmountPaise != nil && *att.QuotedAmountPaise > 0 {
			expMinor = uint64(*att.QuotedAmountPaise)
		}
		writeJSON(w, http.StatusOK, ap2ExecuteResponseDTO{
			TxID:                   att.TxID,
			AttemptID:              att.AttemptID,
			AuthenticatedAgentID:   &authAgentID,
			MissionID:              att.MissionID,
			MerchantID:             att.MerchantID,
			PayeeID:                att.PayeeID,
			Currency:               att.Currency,
			ExpectedAmountMinor:    expMinor,
			RequestedAmountMinor:   uint64(att.AmountPaise),
			Decision:               att.Decision,
			State:                  att.State,
			ReasonCodes:            att.ReasonCodes,
			AP2Verified:            att.AP2Verified,
			PermitIssued:           pSum != nil,
			Permit:                 pSum,
			ProviderExecuted:       false,
			ProviderRef:            ptrOrEmpty(att.ProviderRef),
			CaptureRef:             ptrOrEmpty(att.CaptureRef),
			ProviderIdempotencyKey: ptrOrEmpty(att.ProviderIdempotencyKey),
			CaptureIdempotencyKey:  ptrOrEmpty(att.CaptureIdempotencyKey),
			SettlementStatus:       settlement,
			ApprovalRequired:       att.Decision == "ASK_USER" && att.State == lifecycle.AttemptAskUser,
			ApprovalPath:           approvalPathIf(att.Decision == "ASK_USER" && att.State == lifecycle.AttemptAskUser, att.TxID),
			IsIdempotentReplay:     true,
		})
		return
	}

	rustResp := res.Output.Response

	// Non-ALLOW outcomes: ZERO mock provider execution.
	if rustResp.Decision != "ALLOW" || rustResp.Permit == nil {
		state := lifecycle.AttemptBlocked
		approvalReq := false
		if rustResp.Decision == "ASK_USER" {
			state = lifecycle.AttemptAskUser
			approvalReq = true
		}
		writeJSON(w, http.StatusOK, ap2ExecuteResponseDTO{
			TxID:                 rustResp.TxID,
			AttemptID:            res.AttemptID,
			AuthenticatedAgentID: rustResp.AuthenticatedAgentID,
			MissionID:            rustResp.MissionID,
			MerchantID:           rustResp.MerchantID,
			PayeeID:              rustResp.PayeeID,
			Currency:             rustResp.Currency,
			ExpectedAmountMinor:  rustResp.ExpectedAmountPaise,
			RequestedAmountMinor: rustResp.RequestedAmountPaise,
			Decision:             rustResp.Decision,
			State:                state,
			ReasonCodes:          rustResp.ReasonCodes,
			AP2Verified:          rustResp.AP2Verified,
			PermitIssued:         false,
			ProviderExecuted:     false,
			SettlementStatus:     "NOT_SETTLED",
			ApprovalRequired:     approvalReq,
			ApprovalPath:         approvalPathIf(approvalReq, rustResp.TxID),
			IsIdempotentReplay:   false,
		})
		return
	}

	// ALLOW outcome: execute through KYNEX's existing two-step durable dispatch + capture pipeline.
	p := rustResp.Permit
	pSummary := &permitSummary{
		PermitID:              p.PermitID,
		TxID:                  p.TxID,
		MissionID:             p.MissionID,
		MissionVersion:        p.MissionVersion,
		AgentID:               p.AgentID,
		MerchantID:            p.MerchantID,
		PayeeID:               p.PayeeID,
		AuthorizedAmountPaise: p.AuthorizedAmountPaise,
		Currency:              p.Currency,
		CheckoutHash:          p.CheckoutHash,
		IssuedAtUnixTS:        p.IssuedAtUnixTS,
		ExpiresAtUnixTS:       p.ExpiresAtUnixTS,
		Status:                lifecycle.PermitIssued,
	}

	prep, err := pg.PrepareDispatchTx(r.Context(), rustResp.TxID, authAgentID, s.nowFn(), s.worker.VerifyPermit)
	if err != nil {
		if errors.Is(err, worker.ErrWorkerUnavailable) {
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; no provider dispatch attempted")
			return
		}
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable before dispatch; zero provider calls")
		return
	}
	s.notifyPaymentUpdated(rustResp.TxID)
	if !prep.Allowed {
		pSummary.Status = prep.PermitState
		writeJSON(w, http.StatusOK, ap2ExecuteResponseDTO{
			TxID:                 rustResp.TxID,
			AttemptID:            res.AttemptID,
			AuthenticatedAgentID: rustResp.AuthenticatedAgentID,
			MissionID:            rustResp.MissionID,
			MerchantID:           rustResp.MerchantID,
			PayeeID:              rustResp.PayeeID,
			Currency:             rustResp.Currency,
			ExpectedAmountMinor:  rustResp.ExpectedAmountPaise,
			RequestedAmountMinor: rustResp.RequestedAmountPaise,
			Decision:             "BLOCK",
			State:                lifecycle.AttemptAborted,
			ReasonCodes:          []string{prep.BlockedReason},
			AP2Verified:          rustResp.AP2Verified,
			PermitIssued:         true,
			Permit:               pSummary,
			ProviderExecuted:     false,
			SettlementStatus:     "NOT_DISPATCHED",
		})
		return
	}

	provRes, callErr := s.provider.Authorize(r.Context(), provider.AuthorizeRequest{
		IdempotencyKey: prep.ProviderIdempotencyKey,
		TxID:           prep.TxID,
		PermitID:       prep.PermitID,
		MerchantID:     prep.MerchantID,
		PayeeID:        prep.PayeeID,
		AmountPaise:    prep.AmountPaise,
		Currency:       prep.Currency,
	})
	outcome, settlement, permitState, _, recErr := pg.RecordDispatchOutcomeTx(r.Context(), prep, provRes, callErr, s.nowFn())
	if recErr != nil {
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "UNKNOWN")
		s.notifyPaymentUpdated(prep.TxID)
		writeJSON(w, http.StatusServiceUnavailable, ap2ExecuteResponseDTO{
			TxID:                   prep.TxID,
			AttemptID:              prep.AttemptID,
			AuthenticatedAgentID:   rustResp.AuthenticatedAgentID,
			MissionID:              prep.MissionID,
			MerchantID:             prep.MerchantID,
			PayeeID:                prep.PayeeID,
			Currency:               prep.Currency,
			ExpectedAmountMinor:    rustResp.ExpectedAmountPaise,
			RequestedAmountMinor:   uint64(prep.AmountPaise),
			Decision:               "ALLOW",
			State:                  lifecycle.AttemptUnknown,
			ReasonCodes:            []string{"DATABASE_UNAVAILABLE_AFTER_SENT"},
			AP2Verified:            rustResp.AP2Verified,
			PermitIssued:           true,
			Permit:                 pSummary,
			ProviderExecuted:       true,
			ProviderIdempotencyKey: prep.ProviderIdempotencyKey,
			SettlementStatus:       "UNKNOWN_IN_DOUBT",
		})
		return
	}

	pSummary.Status = permitState
	outState := lifecycle.AttemptFailed
	switch outcome {
	case "PROVIDER_AUTHORIZED":
		outState = lifecycle.AttemptProviderAuthorized
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "PROVIDER_AUTHORIZED")
	case "PROVIDER_FAILURE":
		outState = lifecycle.AttemptFailed
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "DECLINED")
	case "UNKNOWN":
		outState = lifecycle.AttemptUnknown
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "UNKNOWN")
	}
	s.notifyPaymentUpdated(prep.TxID)

	outResp := ap2ExecuteResponseDTO{
		TxID:                   prep.TxID,
		AttemptID:              prep.AttemptID,
		AuthenticatedAgentID:   rustResp.AuthenticatedAgentID,
		MissionID:              prep.MissionID,
		MerchantID:             prep.MerchantID,
		PayeeID:                prep.PayeeID,
		Currency:               prep.Currency,
		ExpectedAmountMinor:    rustResp.ExpectedAmountPaise,
		RequestedAmountMinor:   uint64(prep.AmountPaise),
		Decision:               "ALLOW",
		State:                  outState,
		ReasonCodes:            rustResp.ReasonCodes,
		AP2Verified:            rustResp.AP2Verified,
		PermitIssued:           true,
		Permit:                 pSummary,
		ProviderExecuted:       true,
		ProviderRef:            provRes.ProviderRef,
		ProviderCode:           provRes.Code,
		ProviderIdempotencyKey: prep.ProviderIdempotencyKey,
		SettlementStatus:       settlement,
	}

	// Optional auto-capture (default true for human-present AP2 card completion).
	if outcome == "PROVIDER_AUTHORIZED" && autoCapture {
		capPrep, capPrepErr := pg.PrepareCaptureTx(r.Context(), prep.TxID, authAgentID, s.nowFn(), s.worker.VerifyPermit)
		if capPrepErr == nil {
			s.notifyPaymentUpdated(prep.TxID)
		}
		if capPrepErr == nil && capPrep.Allowed {
			capRes, capCallErr := s.provider.Capture(r.Context(), provider.CaptureRequest{
				IdempotencyKey: capPrep.CaptureIdempotencyKey,
				TxID:           capPrep.TxID,
				PermitID:       capPrep.PermitID,
				ProviderRef:    capPrep.ProviderRef,
				AmountPaise:    capPrep.AmountPaise,
				Currency:       capPrep.Currency,
			})
			capOutcome, capSettlement, capPmtState, capRecErr := pg.RecordCaptureOutcomeTx(r.Context(), capPrep, capRes, capCallErr, s.nowFn())
			outResp.CaptureIdempotencyKey = capPrep.CaptureIdempotencyKey
			if capRecErr != nil {
				outResp.State = lifecycle.AttemptUnknown
				outResp.SettlementStatus = "UNKNOWN_IN_DOUBT"
				s.emitPostPaymentFeedback(r.Context(), capPrep.AttemptID, capPrep.TxID, capPrep.Currency, "UNKNOWN")
				s.notifyPaymentUpdated(capPrep.TxID)
			} else {
				pSummary.Status = capPmtState
				outResp.CaptureRef = capRes.CaptureRef
				if capRes.Code != "" {
					outResp.ProviderCode = capRes.Code
				}
				outResp.SettlementStatus = capSettlement
				switch capOutcome {
				case "CAPTURED":
					outResp.State = lifecycle.AttemptSucceeded
					s.emitPostPaymentFeedback(r.Context(), capPrep.AttemptID, capPrep.TxID, capPrep.Currency, "CAPTURED")
				case "CAPTURE_FAILED", "PROVIDER_FAILURE":
					outResp.State = lifecycle.AttemptFailed
					s.emitPostPaymentFeedback(r.Context(), capPrep.AttemptID, capPrep.TxID, capPrep.Currency, "DECLINED")
				case "UNKNOWN":
					outResp.State = lifecycle.AttemptUnknown
					s.emitPostPaymentFeedback(r.Context(), capPrep.AttemptID, capPrep.TxID, capPrep.Currency, "UNKNOWN")
				}
				s.notifyPaymentUpdated(capPrep.TxID)
			}
		}
	}

	writeJSON(w, http.StatusOK, outResp)
}

type ap2ReceiptRecordRequestDTO struct {
	ReceiptType           string  `json:"receipt_type"`
	Status                string  `json:"status"`
	Reference             string  `json:"reference"`
	PaymentID             string  `json:"payment_id,omitempty"`
	OrderID               string  `json:"order_id,omitempty"`
	PSPConfirmationID     string  `json:"psp_confirmation_id,omitempty"`
	NetworkConfirmationID string  `json:"network_confirmation_id,omitempty"`
	Issuer                string  `json:"issuer,omitempty"`
	IssuedAtUnixTS        int64   `json:"issued_at_unix_ts,omitempty"`
	ErrorCode             string  `json:"error_code,omitempty"`
	ErrorDescription      string  `json:"error_description,omitempty"`
	ReceiptJWT            *string `json:"receipt_jwt,omitempty"`
	ReceiptSigned         bool    `json:"receipt_signed"`
}

func (s *Server) handleRecordAP2Receipt(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	rawBody, err := readBoundedBody(w, r, maxRequestBodyBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	authAgentID, _, ok := s.requireAgent(w, r, rawBody)
	if !ok {
		return
	}
	var req ap2ReceiptRecordRequestDTO
	if err := decodeStrictJSONBytes(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.ReceiptType != "PAYMENT_RECEIPT" && req.ReceiptType != "CHECKOUT_RECEIPT" {
		writeError(w, http.StatusBadRequest, "INVALID_RECEIPT_TYPE", "receipt_type must be PAYMENT_RECEIPT or CHECKOUT_RECEIPT")
		return
	}
	if req.Status != "Success" && req.Status != "Error" {
		writeError(w, http.StatusBadRequest, "INVALID_RECEIPT_STATUS", "status must be Success or Error")
		return
	}
	if strings.TrimSpace(req.Reference) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_RECEIPT_REFERENCE", "reference is required")
		return
	}
	// Never allow claiming a receipt is signed without a compact 3-part JWS.
	receiptJWT := ""
	if req.ReceiptJWT != nil {
		receiptJWT = strings.TrimSpace(*req.ReceiptJWT)
	}
	if req.ReceiptSigned {
		if receiptJWT == "" || len(strings.Split(receiptJWT, ".")) != 3 {
			writeError(w, http.StatusBadRequest, "INVALID_RECEIPT_SIGNATURE_CLAIM", "receipt_signed=true requires a compact 3-part JWS receipt_jwt")
			return
		}
	}

	txID := r.PathValue("tx_id")
	att, err := pg.GetPaymentAttemptByTxID(r.Context(), txID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "PAYMENT_NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to fetch payment attempt")
		return
	}
	if att.AgentID != authAgentID {
		writeError(w, http.StatusForbidden, "PAYMENT_ACCESS_DENIED", "payment belongs to another agent")
		return
	}

	// Refuse fabricating a Success receipt for a non-succeeded/non-authorized attempt.
	if req.Status == "Success" && att.State != lifecycle.AttemptSucceeded && att.State != lifecycle.AttemptProviderAuthorized {
		writeError(w, http.StatusConflict, "INVALID_RECEIPT_FOR_STATE", "cannot record a Success AP2 receipt for a transaction that was not authorized/captured by KYNEX")
		return
	}

	digestSource := rawBody
	format := "UNSIGNED_JSON"
	if receiptJWT != "" {
		digestSource = []byte(receiptJWT)
		if req.ReceiptSigned {
			format = "SIGNED_JWS"
		}
	}
	sum := sha256.Sum256(digestSource)
	shaHex := hex.EncodeToString(sum[:])

	payload := map[string]any{
		"receipt_type":            req.ReceiptType,
		"status":                  req.Status,
		"reference":               req.Reference,
		"receipt_signed":          req.ReceiptSigned,
		"receipt_format":          format,
		"receipt_sha256_hex":      shaHex,
		"payment_id":              req.PaymentID,
		"order_id":                req.OrderID,
		"psp_confirmation_id":     req.PSPConfirmationID,
		"network_confirmation_id": req.NetworkConfirmationID,
		"issuer":                  req.Issuer,
	}
	if req.IssuedAtUnixTS > 0 {
		payload["issued_at_unix_ts"] = req.IssuedAtUnixTS
	}
	if req.ErrorCode != "" {
		payload["error_code"] = req.ErrorCode
	}
	if req.ErrorDescription != "" {
		payload["error_description"] = req.ErrorDescription
	}
	if receiptJWT != "" {
		payload["receipt_jwt"] = receiptJWT
	}

	dedupKey := "ap2_receipt:" + req.ReceiptType + ":" + req.Reference + ":" + req.Status
	if err := pg.RecordAP2EvidenceEventTx(
		r.Context(), att.AttemptID, att.TxID, att.PermitID, att.MissionID, authAgentID,
		dedupKey, "AP2_RECEIPT_RECORDED", "AP2_RECEIPT_ASSOCIATED", payload, s.nowFn(),
	); err != nil {
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to persist AP2 receipt event")
		return
	}
	s.notifyPaymentUpdated(att.TxID)

	writeJSON(w, http.StatusCreated, map[string]any{
		"recorded":           true,
		"tx_id":              att.TxID,
		"attempt_id":         att.AttemptID,
		"receipt_type":       req.ReceiptType,
		"status":             req.Status,
		"reference":          req.Reference,
		"receipt_signed":     req.ReceiptSigned,
		"receipt_format":     format,
		"receipt_sha256_hex": shaHex,
	})
}

func ptrOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func approvalPathIf(cond bool, txID string) string {
	if !cond {
		return ""
	}
	return "/decisions/" + txID
}
