package server

import (
	"errors"
	"net/http"

	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/provider"
	"github.com/payguard/gateway/internal/worker"
)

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

	res, err := s.durable.AuthorizeWithRustTx(r.Context(), authAgentID, rustReq, s.nowFn(), func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error) {
		return s.worker.EvaluateAuthoritative(input)
	})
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
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"tx_id":             txID,
			"outcome":           "UNKNOWN",
			"settlement_status": "UNKNOWN_IN_DOUBT",
			"permit_id":         prep.PermitID,
			"retry_prohibited":  true,
		})
		return
	}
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
