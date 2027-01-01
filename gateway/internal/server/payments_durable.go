package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/kynex/gateway/internal/db"
	"github.com/kynex/gateway/internal/lifecycle"
	"github.com/kynex/gateway/internal/provider"
	"github.com/kynex/gateway/internal/tazama"
	"github.com/kynex/gateway/internal/worker"
)

func (s *Server) buildRiskContext(ctx context.Context, authAgentID string, rustReq worker.RustAuthorizationRequest) (*db.AuthorizeRiskContext, bool, error) {
	if s.riskEvaluator == nil {
		return nil, false, nil
	}
	now := s.nowFn().UTC()

	// Stage 1: Read-only preflight + dry-run Rust evaluation (ZERO database row lock held).
	// Skip calling Tazama if request is replay/duplicate/capability-denied or definitively core-BLOCKed.
	pre, err := s.durable.PreflightAuthorizeSnapshot(ctx, authAgentID, rustReq, now)
	if err != nil {
		return nil, false, err
	}
	if pre.SkipExternalRisk {
		return nil, true, nil
	}
	dryOut, err := s.worker.EvaluateAuthoritative(worker.AuthoritativeEvalInput{
		AuthenticatedAgentID:    authAgentID,
		AgentAP2PublicJWK:       pre.AgentAP2PublicJWK,
		Mission:                 pre.MissionSnap,
		Merchant:                pre.MerchantSnap,
		Approval:                pre.ApprovalSnap,
		RecentAttemptTimestamps: pre.RecentAttemptTS,
		RequireExternalRisk:     false,
		Request:                 rustReq,
	})
	if err != nil {
		return nil, false, err
	}
	if dryOut.Response.Decision == "BLOCK" {
		// Core KYNEX rules already definitively blocked this request; do not send to Tazama.
		return nil, true, nil
	}

	// Stage 2: Execute Tazama v4.0.0 risk evaluation completely outside any DB lock/transaction.
	riskRes := s.riskEvaluator.Evaluate(ctx, tazama.RiskEvalRequest{
		TxID:        rustReq.TxID,
		MissionID:   rustReq.MissionID,
		UserID:      pre.MissionOwnerUserID,
		AgentID:     authAgentID,
		MerchantID:  rustReq.MerchantID,
		PayeeID:     rustReq.PayeeID,
		AmountPaise: rustReq.PriceBreakdown.FinalPayablePaise,
		Currency:    rustReq.Currency,
		ServerTime:  now,
	})

	var evalIDPtr, msgIDPtr, e2ePtr, detailPtr *string
	if riskRes.TazamaEvaluationID != "" {
		v := riskRes.TazamaEvaluationID
		evalIDPtr = &v
	}
	if riskRes.TazamaMsgID != "" {
		v := riskRes.TazamaMsgID
		msgIDPtr = &v
	}
	if riskRes.EndToEndID != "" {
		v := riskRes.EndToEndID
		e2ePtr = &v
	}
	if riskRes.Detail != "" {
		v := riskRes.Detail
		detailPtr = &v
	}

	return &db.AuthorizeRiskContext{
		RequireExternalRisk: true,
		Evidence: &worker.ExternalRiskEvidence{
			PolicyVersion:      riskRes.PolicyVersion,
			TxID:               rustReq.TxID,
			MissionID:          rustReq.MissionID,
			MerchantID:         rustReq.MerchantID,
			PayeeID:            rustReq.PayeeID,
			AmountPaise:        rustReq.PriceBreakdown.FinalPayablePaise,
			Currency:           rustReq.Currency,
			Verdict:            riskRes.Verdict,
			TazamaEvaluationID: evalIDPtr,
			TazamaMsgID:        msgIDPtr,
			EndToEndID:         e2ePtr,
			EvaluatedAtUnixTS:  riskRes.EvaluatedAt.UTC().Unix(),
			MaxAgeSecs:         30,
			Detail:             detailPtr,
		},
		Record: &db.RiskEvaluationRecord{
			TxID:                  rustReq.TxID,
			TazamaEvaluationID:    riskRes.TazamaEvaluationID,
			TazamaMsgID:           riskRes.TazamaMsgID,
			EndToEndID:            riskRes.EndToEndID,
			TenantID:              riskRes.TenantID,
			PolicyVersion:         riskRes.PolicyVersion,
			ProviderName:          "tazama-v4.0.0",
			Verdict:               riskRes.Verdict,
			TazamaStatus:          riskRes.TazamaStatus,
			TypologyScore:         riskRes.TypologyScore,
			AlertThreshold:        riskRes.AlertThreshold,
			InterdictionThreshold: riskRes.InterdictionThreshold,
			ReasonCodes:           riskRes.ReasonCodes,
			EvidenceDigestHex:     riskRes.EvidenceDigestHex,
			EvidenceJSON:          riskRes.EvidenceJSON,
			LatencyMs:             riskRes.LatencyMs,
			EvaluatedAt:           riskRes.EvaluatedAt,
		},
	}, false, nil
}

func (s *Server) emitPostPaymentFeedback(ctx context.Context, attemptID, txID, currency, stage string) {
	if s.riskEvaluator == nil || s.durable == nil || attemptID == "" {
		return
	}
	fb := s.riskEvaluator.SendPostPaymentFeedback(ctx, tazama.FeedbackRequest{
		TxID:         txID,
		PaymentStage: stage,
		Currency:     currency,
		ServerTime:   s.nowFn().UTC(),
	})
	errMsg := ""
	if fb.Error != nil {
		errMsg = fb.Error.Error()
		s.logger.Printf("tazama feedback failed: tx_id=%s stage=%s err=%v", txID, stage, fb.Error)
	}
	if fb.IsoTxSts == "" {
		return
	}
	if err := s.durable.RecordRiskFeedback(ctx, db.RiskFeedbackRecord{
		AttemptID:    attemptID,
		TxID:         txID,
		PaymentStage: stage,
		IsoTxSts:     fb.IsoTxSts,
		TazamaMsgID:  fb.TazamaMsgID,
		EndToEndID:   fb.EndToEndID,
		Delivered:    fb.Delivered,
		ErrorMessage: errMsg,
		SentAt:       s.nowFn().UTC(),
	}); err != nil {
		s.logger.Printf("warning: failed to persist risk feedback event: tx_id=%s err=%v", txID, err)
	}
}

func (s *Server) handleAuthorizePaymentDurable(w http.ResponseWriter, r *http.Request, authAgentID string, req authorizePaymentRequestDTO) {
	rustReq := worker.RustAuthorizationRequest{
		TxID:                   req.TxID,
		IdempotencyKey:         req.IdempotencyKey,
		ClaimedAgentID:         authAgentID,
		MissionID:              req.MissionID,
		ExpectedMissionVersion: req.ExpectedMissionVersion,
		MerchantID:             req.MerchantID,
		CheckoutDomain:         req.CheckoutDomain,
		PayeeID:                req.PayeeID,
		Currency:               req.Currency,
		ExpectedTotalPaise:     req.ExpectedTotalPaise,
		LineItems:              req.LineItems,
		PriceBreakdown:         req.PriceBreakdown,
		CheckoutHash:           req.CheckoutHash,
		ApprovalToken:          req.ApprovalToken,
		UntrustedAgentContext:  req.UntrustedAgentContext,
		AP2Bundle:              req.AP2Bundle,
		SellerQuote:            req.SellerQuote,
	}

	riskCtx, _, preErr := s.buildRiskContext(r.Context(), authAgentID, rustReq)
	if preErr != nil {
		if errors.Is(preErr, worker.ErrWorkerUnavailable) {
			s.logger.Printf("worker preflight authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, preErr)
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; failing closed")
			return
		}
		s.logger.Printf("preflight authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, preErr)
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "authoritative persistence failed; failing closed")
		return
	}

	// Stage 3: Locked PostgreSQL transaction + final authoritative Rust evaluation.
	var res *db.AuthorizeTxResult
	var err error
	if riskCtx != nil {
		res, err = s.durable.AuthorizeWithRustAndRiskTx(r.Context(), authAgentID, rustReq, riskCtx, s.nowFn(), func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error) {
			return s.worker.EvaluateAuthoritative(input)
		})
	} else {
		res, err = s.durable.AuthorizeWithRustTx(r.Context(), authAgentID, rustReq, s.nowFn(), func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error) {
			return s.worker.EvaluateAuthoritative(input)
		})
	}
	if err != nil {
		if errors.Is(err, worker.ErrWorkerUnavailable) {
			s.logger.Printf("worker authoritative authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, err)
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; failing closed")
			return
		}
		s.logger.Printf("durable authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, err)
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "authoritative persistence failed; failing closed")
		return
	}

	if res.DecisionOverride != "" {
		if res.AttemptID != "" && !res.IsReplay {
			s.notifyPaymentUpdated(req.TxID)
		}

		writeJSON(w, http.StatusOK, authorizePaymentResponseDTO{
			TxID:                 req.TxID,
			AuthenticatedAgentID: &authAgentID,
			ClaimedAgentID:       authAgentID,
			MissionID:            req.MissionID,
			ExpectedAmountPaise:  req.ExpectedTotalPaise,
			RequestedAmountPaise: req.PriceBreakdown.FinalPayablePaise,
			Currency:             req.Currency,
			MerchantID:           req.MerchantID,
			CheckoutDomain:       req.CheckoutDomain,
			PayeeID:              req.PayeeID,
			Decision:             res.DecisionOverride,
			ReasonCodes:          res.ReasonOverride,
			PermitIssued:         false,
			IsIdempotentReplay:   res.IsReplay,
			SettlementStatus:     "NOT_SETTLED",
		})
		return
	}

	if res.IsReplay && len(res.ReplayResponse) > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.ReplayResponse)
		return
	}

	rustResp := res.Output.Response
	var summary *permitSummary
	permitIssued := false
	if rustResp.Decision == "ALLOW" && rustResp.Permit != nil {
		permitIssued = true
		p := rustResp.Permit
		summary = &permitSummary{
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
			Status:                "ISSUED_NOT_DISPATCHED",
		}
	}

	if res.AttemptID != "" && !res.IsReplay {
		s.notifyPaymentUpdated(req.TxID)
	}

	writeJSON(w, http.StatusOK, authorizePaymentResponseDTO{
		TxID:                 rustResp.TxID,
		AuthenticatedAgentID: rustResp.AuthenticatedAgentID,
		ClaimedAgentID:       rustResp.ClaimedAgentID,
		MissionID:            rustResp.MissionID,
		ExpectedAmountPaise:  rustResp.ExpectedAmountPaise,
		RequestedAmountPaise: rustResp.RequestedAmountPaise,
		Currency:             rustResp.Currency,
		MerchantID:           rustResp.MerchantID,
		CheckoutDomain:       rustResp.CheckoutDomain,
		PayeeID:              rustResp.PayeeID,
		Decision:             rustResp.Decision,
		ReasonCodes:          rustResp.ReasonCodes,
		PermitIssued:         permitIssued,
		Permit:               summary,
		IsIdempotentReplay:   rustResp.IsIdempotentReplay,
		AP2Verified:          rustResp.AP2Verified,
		SettlementStatus:     "NOT_SETTLED",
	})
}

func (s *Server) handleDispatchPaymentDurable(w http.ResponseWriter, r *http.Request, authAgentID, txID string) {
	prep, err := s.durable.PrepareDispatchTx(r.Context(), txID, authAgentID, s.nowFn(), s.worker.VerifyPermit)
	if err != nil {
		if errors.Is(err, worker.ErrWorkerUnavailable) {
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; no provider dispatch attempted")
			return
		}
		s.logger.Printf("durable dispatch prepare error: tx_id=%s agent_id=%s err=%v", txID, authAgentID, err)
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable before dispatch; failing closed with zero provider calls")
		return
	}
	if !prep.Allowed {
		s.notifyPaymentUpdated(txID)
		var pmtID, pmtState *string
		if prep.PermitID != "" {
			id := prep.PermitID
			pmtID = &id
		}
		if prep.PermitState != "" {
			st := prep.PermitState
			pmtState = &st
		}
		reason := prep.BlockedReason
		writeJSON(w, http.StatusOK, map[string]any{
			"tx_id":             txID,
			"outcome":           "BLOCKED",
			"settlement_status": "NOT_DISPATCHED",
			"permit_id":         pmtID,
			"permit_state":      pmtState,
			"reason_code":       reason,
		})
		return
	}

	// External provider call executes ONLY after durable SENT commit!
	s.notifyPaymentUpdated(txID)
	provRes, callErr := s.provider.Authorize(r.Context(), provider.AuthorizeRequest{
		IdempotencyKey: prep.ProviderIdempotencyKey,
		TxID:           prep.TxID,
		PermitID:       prep.PermitID,
		MerchantID:     prep.MerchantID,
		PayeeID:        prep.PayeeID,
		AmountPaise:    prep.AmountPaise,
		Currency:       prep.Currency,
	})

	outcome, settlement, permitState, retryProhibited, recErr := s.durable.RecordDispatchOutcomeTx(r.Context(), prep, provRes, callErr, s.nowFn())
	if recErr != nil {
		s.logger.Printf("durable dispatch outcome persist error: tx_id=%s err=%v", txID, recErr)
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "UNKNOWN")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"tx_id":             txID,
			"outcome":           "UNKNOWN",
			"settlement_status": "UNKNOWN_IN_DOUBT",
			"permit_id":         prep.PermitID,
			"retry_prohibited":  true,
			"error_code":        "DATABASE_UNAVAILABLE_AFTER_SENT",
		})
		return
	}

	switch outcome {
	case "PROVIDER_AUTHORIZED":
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "PROVIDER_AUTHORIZED")
	case "PROVIDER_FAILURE":
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "DECLINED")
	case "UNKNOWN":
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "UNKNOWN")
	}
	s.notifyPaymentUpdated(txID)

	resp := map[string]any{
		"tx_id":                    txID,
		"outcome":                  outcome,
		"settlement_status":        settlement,
		"permit_id":                prep.PermitID,
		"permit_state":             permitState,
		"retry_prohibited":         retryProhibited,
		"provider_idempotency_key": prep.ProviderIdempotencyKey,
	}
	if provRes.ProviderRef != "" {
		resp["provider_ref"] = provRes.ProviderRef
	}
	if provRes.Code != "" {
		resp["provider_code"] = provRes.Code
	}
	if callErr != nil {
		resp["reason_code"] = "PROVIDER_TIMEOUT_UNKNOWN_STATE"
	} else if !provRes.Approved {
		resp["reason_code"] = "PROVIDER_DECLINED_INSUFFICIENT_FUNDS"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCapturePayment(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	rawBody, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		writeBlockedError(w, http.StatusBadRequest, "FORBIDDEN_OR_UNKNOWN_FIELD", err.Error())
		return
	}
	authAgentID, _, ok := s.requireAgent(w, r, rawBody)
	if !ok {
		return
	}
	if err := decodeEmptyOrEmptyObjectBytes(rawBody); err != nil {
		writeBlockedError(w, http.StatusBadRequest, "FORBIDDEN_OR_UNKNOWN_FIELD", err.Error())
		return
	}
	txID := r.PathValue("tx_id")

	prep, err := pg.PrepareCaptureTx(r.Context(), txID, authAgentID, s.nowFn(), s.worker.VerifyPermit)
	if err != nil {
		if errors.Is(err, worker.ErrWorkerUnavailable) {
			writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; capture aborted")
			return
		}
		writeBlockedError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable before capture; failing closed")
		return
	}
	if !prep.Allowed {
		s.notifyPaymentUpdated(txID)
		writeJSON(w, http.StatusOK, map[string]any{
			"tx_id":             txID,
			"outcome":           "BLOCKED",
			"settlement_status": "NOT_CAPTURED",
			"permit_id":         prep.PermitID,
			"permit_state":      prep.PermitState,
			"reason_code":       prep.BlockedReason,
		})
		return
	}

	s.notifyPaymentUpdated(txID)
	capRes, callErr := s.provider.Capture(r.Context(), provider.CaptureRequest{
		IdempotencyKey: prep.CaptureIdempotencyKey,
		TxID:           prep.TxID,
		PermitID:       prep.PermitID,
		ProviderRef:    prep.ProviderRef,
		AmountPaise:    prep.AmountPaise,
		Currency:       prep.Currency,
	})

	outcome, settlement, permitState, recErr := pg.RecordCaptureOutcomeTx(r.Context(), prep, capRes, callErr, s.nowFn())
	if recErr != nil {
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "UNKNOWN")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"tx_id":             txID,
			"outcome":           "UNKNOWN",
			"settlement_status": "UNKNOWN_IN_DOUBT",
			"permit_id":         prep.PermitID,
			"retry_prohibited":  true,
		})
		return
	}
	switch outcome {
	case "CAPTURED":
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "CAPTURED")
	case "CAPTURE_FAILED":
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "DECLINED")
	case "UNKNOWN":
		s.emitPostPaymentFeedback(r.Context(), prep.AttemptID, prep.TxID, prep.Currency, "UNKNOWN")
	}
	s.notifyPaymentUpdated(txID)

	resp := map[string]any{
		"tx_id":                   txID,
		"outcome":                 outcome,
		"settlement_status":       settlement,
		"permit_id":               prep.PermitID,
		"permit_state":            permitState,
		"capture_idempotency_key": prep.CaptureIdempotencyKey,
	}
	if capRes.CaptureRef != "" {
		resp["capture_ref"] = capRes.CaptureRef
	}
	if capRes.Code != "" {
		resp["provider_code"] = capRes.Code
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListPayments(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	statusFilter := r.URL.Query().Get("status")
	limit := 100
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		if n, err := strconv.Atoi(rawLim); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	payments, err := pg.ListPaymentAttemptsByOwner(r.Context(), sess.User.ID, statusFilter, limit)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to list payments")
		return
	}
	if payments == nil {
		payments = []db.PaymentAttemptView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"payments": payments})
}

func (s *Server) handleCancelPayment(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	body, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSONBytes(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
	}
	txID := r.PathValue("tx_id")
	updated, err := pg.CancelAskUserAttemptTx(r.Context(), txID, sess.User.ID, req.Reason, s.nowFn())
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			writeError(w, http.StatusNotFound, "PAYMENT_NOT_FOUND", err.Error())
		case errors.Is(err, db.ErrForbidden):
			writeError(w, http.StatusForbidden, "MISSION_OWNERSHIP_REQUIRED", "payment belongs to another user")
		case errors.Is(err, db.ErrInvalidTransition):
			writeError(w, http.StatusConflict, "PAYMENT_NOT_CANCELLABLE", "only paused ASK_USER payments can be cancelled by the user")
		default:
			writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to cancel payment")
		}
		return
	}
	s.notifyPaymentUpdated(txID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleGetPaymentAttempt(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	txID := r.PathValue("tx_id")
	att, err := pg.GetPaymentAttemptByTxID(r.Context(), txID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "PAYMENT_NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", err.Error())
		return
	}
	token, hasTok := extractBearerToken(r)
	if hasTok {
		if isAdmin, _ := s.store.VerifyAdmin(token); isAdmin {
			writeJSON(w, http.StatusOK, att)
			return
		}
	}
	if _, _, _, isAgent := s.store.AuthenticateAgentBearer(r.Context(), token); isAgent {
		authAgentID, _, ok := s.requireAgent(w, r, nil)
		if !ok {
			return
		}
		if att.AgentID != authAgentID {
			writeError(w, http.StatusForbidden, "PAYMENT_ACCESS_DENIED", "payment belongs to another agent")
			return
		}
		writeJSON(w, http.StatusOK, att)
		return
	}
	if r.Header.Get(headerAgentID) != "" {
		authAgentID, _, ok := s.requireAgent(w, r, nil)
		if !ok {
			return
		}
		if att.AgentID != authAgentID {
			writeError(w, http.StatusForbidden, "PAYMENT_ACCESS_DENIED", "payment belongs to another agent")
			return
		}
		writeJSON(w, http.StatusOK, att)
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	if att.MissionOwnerUserID != sess.User.ID {
		writeError(w, http.StatusForbidden, "MISSION_OWNERSHIP_REQUIRED", "payment belongs to another user")
		return
	}
	writeJSON(w, http.StatusOK, att)
}

func (s *Server) handleReconcilePayment(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	txID := r.PathValue("tx_id")
	att, err := pg.GetPaymentAttemptByTxID(r.Context(), txID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "PAYMENT_NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", err.Error())
		return
	}
	token, _ := extractBearerToken(r)
	isAdmin, _ := s.store.VerifyAdmin(token)
	if !isAdmin {
		sess, ok := s.requireUserSession(w, r)
		if !ok {
			return
		}
		if att.MissionOwnerUserID != sess.User.ID {
			writeError(w, http.StatusForbidden, "MISSION_OWNERSHIP_REQUIRED", "only admin or mission owner may trigger reconciliation")
			return
		}
	}
	newState, err := pg.ReconcileSingleAttempt(r.Context(), txID, "api-manual-reconciler", s.provider, s.nowFn())
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusConflict, "NOT_RECONCILABLE", "payment is not in SENT, CAPTURE_SENT, or UNKNOWN state")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "RECONCILE_FAILED", err.Error())
		return
	}
	switch newState {
	case lifecycle.AttemptProviderAuthorized:
		s.emitPostPaymentFeedback(r.Context(), att.AttemptID, att.TxID, att.Currency, "PROVIDER_AUTHORIZED")
	case lifecycle.AttemptSucceeded:
		s.emitPostPaymentFeedback(r.Context(), att.AttemptID, att.TxID, att.Currency, "CAPTURED")
	case lifecycle.AttemptFailed:
		s.emitPostPaymentFeedback(r.Context(), att.AttemptID, att.TxID, att.Currency, "DECLINED")
	}
	s.notifyPaymentUpdated(txID)
	writeJSON(w, http.StatusOK, map[string]any{"tx_id": txID, "state": newState})
}

func (s *Server) handleCreateAuditCheckpoint(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.anchor == nil {
		writeError(w, http.StatusNotImplemented, "CHECKPOINT_ANCHOR_UNCONFIGURED", "audit checkpoint anchor service is not configured")
		return
	}
	cp, err := s.anchor.AnchorNow(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CHECKPOINT_ANCHOR_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, cp)
}

func (s *Server) handleVerifyAuditChain(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditVerifier == nil {
		writeError(w, http.StatusNotImplemented, "AUDIT_VERIFIER_UNCONFIGURED", "audit verifier is not configured")
		return
	}
	report, err := s.auditVerifier.Verify(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUDIT_VERIFY_FAILED", err.Error())
		return
	}
	status := http.StatusOK
	if !report.Valid {
		status = http.StatusConflict
	}
	writeJSON(w, status, report)
}
