package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/worker"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// Server exposes PAYGUARD Phase 2 HTTP endpoints backed by one persistent Rust worker.
type Server struct {
	store  *auth.Store
	worker *worker.Client
	logger *log.Logger
	mux    *http.ServeMux
	nowFn  func() time.Time
}

// New constructs the HTTP gateway mux and routes.
func New(store *auth.Store, workerClient *worker.Client, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	s := &Server{
		store:  store,
		worker: workerClient,
		logger: logger,
		mux:    http.NewServeMux(),
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("POST /v1/agents/register", s.handleRegisterAgent)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/capabilities/grant", s.handleGrantCapability)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/capabilities/revoke", s.handleRevokeCapability)
	s.mux.HandleFunc("POST /v1/payments/authorize", s.handleAuthorizePayment)
	s.mux.HandleFunc("POST /v1/payments/{tx_id}/dispatch", s.handleDispatchPayment)
}

type apiError struct {
	ErrorCode        string `json:"error_code"`
	Message          string `json:"message"`
	Decision         string `json:"decision,omitempty"`
	PermitIssued     *bool  `json:"permit_issued,omitempty"`
	SettlementStatus string `json:"settlement_status,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeBlockedError(w http.ResponseWriter, status int, code, msg string) {
	issued := false
	writeJSON(w, status, apiError{
		ErrorCode:        code,
		Message:          msg,
		Decision:         "BLOCK",
		PermitIssued:     &issued,
		SettlementStatus: "NOT_SETTLED",
	})
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{
		ErrorCode: code,
		Message:   msg,
	})
}

func extractBearerToken(r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return "", false
	}
	parts := strings.SplitN(hdr, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", false
	}
	return token, true
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return errors.New("failed to read request body or body exceeds limit")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return errors.New("request body must not be empty")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func decodeEmptyOrEmptyObject(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return errors.New("failed to read request body")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return errors.New("dispatch body must be empty or {}")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("dispatch body must contain a single JSON object")
	}
	if len(obj) != 0 {
		return errors.New("dispatch body must not supply permits, decisions, timestamps, or unknown fields")
	}
	return nil
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	token, ok := extractBearerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AUTH", "missing or malformed Authorization Bearer token")
		return false
	}
	isAdmin, isAgent := s.store.VerifyAdmin(token)
	if isAdmin {
		return true
	}
	if isAgent {
		writeError(w, http.StatusForbidden, "ADMIN_AUTHORITY_REQUIRED", "agents are prohibited from performing administrative actions")
		return false
	}
	writeError(w, http.StatusUnauthorized, "INVALID_ADMIN_CREDENTIAL", "invalid administrative bearer token")
	return false
}

func (s *Server) requireAgent(w http.ResponseWriter, r *http.Request) (agentID string, rawToken string, ok bool) {
	token, hasToken := extractBearerToken(r)
	if !hasToken {
		writeBlockedError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AUTH", "missing or malformed Authorization Bearer token")
		return "", "", false
	}
	id, isAdmin, authenticated := s.store.AuthenticateAgent(token)
	if isAdmin {
		writeBlockedError(w, http.StatusForbidden, "AGENT_CREDENTIAL_REQUIRED", "administrative token cannot submit agent payment requests")
		return "", "", false
	}
	if !authenticated {
		writeBlockedError(w, http.StatusUnauthorized, "AGENT_AUTHENTICATION_FAILED", "invalid or unregistered agent bearer token")
		return "", "", false
	}
	return id, token, true
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	health, err := s.worker.Health()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"gateway_status": "degraded",
			"gateway_pid":    os.Getpid(),
			"worker_status":  "unavailable",
			"error_code":     "WORKER_UNAVAILABLE",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"gateway_status": "ok",
		"gateway_pid":    os.Getpid(),
		"worker_status":  health.Status,
		"worker":         health,
	})
}

type registerAgentRequestDTO struct {
	AgentID               string          `json:"agent_id"`
	DisplayName           string          `json:"display_name"`
	RequestedCapabilities []string        `json:"requested_capabilities"`
	AP2PublicJWK          json.RawMessage `json:"ap2_public_jwk,omitempty"`
}

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req registerAgentRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := s.store.ValidateNewAgent(req.AgentID, req.DisplayName, req.RequestedCapabilities); err != nil {
		status := http.StatusBadRequest
		code := "INVALID_AGENT_REGISTRATION"
		if errors.Is(err, auth.ErrAgentAlreadyExists) {
			status = http.StatusConflict
			code = "AGENT_ALREADY_EXISTS"
		}
		writeError(w, status, code, err.Error())
		return
	}

	rawToken, tokenHash, err := auth.GenerateAgentToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CREDENTIAL_GENERATION_FAILED", "failed to generate agent credential")
		return
	}

	if _, err := s.worker.RegisterAgent(req.AgentID, rawToken, req.AP2PublicJWK); err != nil {
		if errors.Is(err, worker.ErrWorkerUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable")
			return
		}
		writeError(w, http.StatusBadGateway, "WORKER_REGISTRATION_FAILED", err.Error())
		return
	}

	record := &auth.AgentRecord{
		AgentID:               req.AgentID,
		DisplayName:           strings.TrimSpace(req.DisplayName),
		RequestedCapabilities: req.RequestedCapabilities,
		TokenHash:             tokenHash,
		RegisteredAt:          s.nowFn(),
	}
	if err := s.store.CommitAgent(record); err != nil {
		writeError(w, http.StatusConflict, "AGENT_ALREADY_EXISTS", err.Error())
		return
	}

	s.logger.Printf("agent registered: agent_id=%s caps=%v", record.AgentID, record.RequestedCapabilities)

	writeJSON(w, http.StatusCreated, map[string]any{
		"agent_id":               record.AgentID,
		"display_name":           record.DisplayName,
		"requested_capabilities": record.RequestedCapabilities,
		"registered_at":          record.RegisteredAt,
		"agent_credential":       rawToken,
		"credential_note":        "Returned once. PAYGUARD stores only its SHA-256 hash in the gateway and an HMAC tag in Rust.",
		"capability_status":      "NONE_GRANTED_YET",
	})
}

type grantCapabilityRequestDTO struct {
	MissionID        string `json:"mission_id"`
	Scope            string `json:"scope"`
	ExpiresInSeconds *int64 `json:"expires_in_seconds,omitempty"`
}

func (s *Server) handleGrantCapability(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	agentID := r.PathValue("agent_id")
	var req grantCapabilityRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	grant, err := s.store.GrantCapability(agentID, req.MissionID, req.Scope, req.ExpiresInSeconds, s.nowFn())
	if err != nil {
		status := http.StatusBadRequest
		code := "INVALID_CAPABILITY_GRANT"
		if errors.Is(err, auth.ErrAgentNotFound) {
			status = http.StatusNotFound
			code = "AGENT_NOT_FOUND"
		}
		writeError(w, status, code, err.Error())
		return
	}
	s.logger.Printf("capability granted: grant_id=%s agent_id=%s mission_id=%s scope=%s", grant.GrantID, grant.AgentID, grant.MissionID, grant.Scope)
	writeJSON(w, http.StatusCreated, grant)
}

type revokeCapabilityRequestDTO struct {
	MissionID string `json:"mission_id"`
	Scope     string `json:"scope,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func (s *Server) handleRevokeCapability(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	agentID := r.PathValue("agent_id")
	var req revokeCapabilityRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	scope := req.Scope
	if strings.TrimSpace(scope) == "" {
		scope = auth.CapabilityPaymentsCreate
	}
	grant, err := s.store.RevokeCapability(agentID, req.MissionID, scope, req.Reason, s.nowFn())
	if err != nil {
		status := http.StatusBadRequest
		code := "INVALID_CAPABILITY_REVOKE"
		if errors.Is(err, auth.ErrAgentNotFound) {
			status = http.StatusNotFound
			code = "AGENT_NOT_FOUND"
		} else if errors.Is(err, auth.ErrGrantNotFound) {
			status = http.StatusNotFound
			code = "GRANT_NOT_FOUND"
		}
		writeError(w, status, code, err.Error())
		return
	}
	s.logger.Printf("capability revoked: grant_id=%s agent_id=%s mission_id=%s scope=%s", grant.GrantID, grant.AgentID, grant.MissionID, grant.Scope)
	writeJSON(w, http.StatusOK, grant)
}

// authorizePaymentRequestDTO intentionally excludes evaluation_unix_ts, trusted_now,
// decision, permit, hmac_tag_hex, and any authenticated=true flags.
// With DisallowUnknownFields(), any injection attempt fails closed with 400 Bad Request.
type authorizePaymentRequestDTO struct {
	TxID                   string                `json:"tx_id"`
	IdempotencyKey         string                `json:"idempotency_key"`
	ClaimedAgentID         string                `json:"claimed_agent_id,omitempty"`
	MissionID              string                `json:"mission_id"`
	ExpectedMissionVersion uint64                `json:"expected_mission_version"`
	MerchantID             string                `json:"merchant_id"`
	CheckoutDomain         string                `json:"checkout_domain"`
	PayeeID                string                `json:"payee_id"`
	Currency               string                `json:"currency"`
	ExpectedTotalPaise     uint64                `json:"expected_total_paise"`
	LineItems              []worker.LineItem     `json:"line_items"`
	PriceBreakdown         worker.PriceBreakdown `json:"price_breakdown"`
	CheckoutHash           string                `json:"checkout_hash"`
	ApprovalToken          *string               `json:"approval_token,omitempty"`
	UntrustedAgentContext  *string               `json:"untrusted_agent_context,omitempty"`
	AP2Bundle              json.RawMessage       `json:"ap2_bundle,omitempty"`
}

// permitSummary redacts hmac_tag_hex and explicitly states the permit is NOT settlement.
type permitSummary struct {
	PermitID              string `json:"permit_id"`
	TxID                  string `json:"tx_id"`
	MissionID             string `json:"mission_id"`
	AgentID               string `json:"agent_id"`
	MerchantID            string `json:"merchant_id"`
	PayeeID               string `json:"payee_id"`
	AuthorizedAmountPaise uint64 `json:"authorized_amount_paise"`
	Currency              string `json:"currency"`
	CheckoutHash          string `json:"checkout_hash"`
	IssuedAtUnixTS        int64  `json:"issued_at_unix_ts"`
	ExpiresAtUnixTS       int64  `json:"expires_at_unix_ts"`
	Status                string `json:"status"`
}

type authorizePaymentResponseDTO struct {
	TxID                 string         `json:"tx_id"`
	AuthenticatedAgentID *string        `json:"authenticated_agent_id"`
	ClaimedAgentID       string         `json:"claimed_agent_id"`
	MissionID            string         `json:"mission_id"`
	ExpectedAmountPaise  uint64         `json:"expected_amount_paise"`
	RequestedAmountPaise uint64         `json:"requested_amount_paise"`
	Currency             string         `json:"currency"`
	MerchantID           string         `json:"merchant_id"`
	CheckoutDomain       string         `json:"checkout_domain"`
	PayeeID              string         `json:"payee_id"`
	Decision             string         `json:"decision"`
	ReasonCodes          []string       `json:"reason_codes"`
	PermitIssued         bool           `json:"permit_issued"`
	Permit               *permitSummary `json:"permit,omitempty"`
	IsIdempotentReplay   bool           `json:"is_idempotent_replay"`
	AP2Verified          *bool          `json:"ap2_verified,omitempty"`
	SettlementStatus     string         `json:"settlement_status"`
}

func (s *Server) handleAuthorizePayment(w http.ResponseWriter, r *http.Request) {
	authAgentID, rawToken, ok := s.requireAgent(w, r)
	if !ok {
		return
	}

	var req authorizePaymentRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_OR_FORBIDDEN_REQUEST", err.Error())
		return
	}

	if req.ClaimedAgentID != "" && req.ClaimedAgentID != authAgentID {
		writeBlockedError(w, http.StatusForbidden, "AGENT_IDENTITY_SPOOFING", "claimed_agent_id does not match authenticated agent")
		return
	}
	claimedAgentID := req.ClaimedAgentID
	if claimedAgentID == "" {
		claimedAgentID = authAgentID
	}

	if capErr := s.store.CheckCapability(authAgentID, req.MissionID, auth.CapabilityPaymentsCreate, s.nowFn()); capErr != nil {
		writeBlockedError(w, http.StatusForbidden, capErr.Code, capErr.Message)
		return
	}

	rustReq := worker.RustAuthorizationRequest{
		TxID:                   req.TxID,
		IdempotencyKey:         req.IdempotencyKey,
		ClaimedAgentID:         claimedAgentID,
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
	}

	rustResp, err := s.worker.Authorize(authAgentID, rawToken, rustReq)
	if err != nil {
		s.logger.Printf("worker authorize error: tx_id=%s agent_id=%s err=%v", req.TxID, authAgentID, err)
		writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; failing closed")
		return
	}

	var summary *permitSummary
	permitIssued := false
	if rustResp.Decision == "ALLOW" && rustResp.Permit != nil {
		permitIssued = true
		p := rustResp.Permit
		s.store.RecordAuthorizedTx(p.TxID, authAgentID, p.MissionID)
		summary = &permitSummary{
			PermitID:              p.PermitID,
			TxID:                  p.TxID,
			MissionID:             p.MissionID,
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

	s.logger.Printf("authorize result: tx_id=%s agent_id=%s mission_id=%s decision=%s permit_issued=%t", rustResp.TxID, authAgentID, rustResp.MissionID, rustResp.Decision, permitIssued)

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

func (s *Server) handleDispatchPayment(w http.ResponseWriter, r *http.Request) {
	authAgentID, rawToken, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	txID := r.PathValue("tx_id")
	if strings.TrimSpace(txID) == "" {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_TX_ID", "tx_id is required")
		return
	}
	if err := decodeEmptyOrEmptyObject(w, r); err != nil {
		writeBlockedError(w, http.StatusBadRequest, "FORBIDDEN_OR_UNKNOWN_FIELD", err.Error())
		return
	}

	if owner, found := s.store.LookupAuthorizedTx(txID); found {
		if owner.AgentID != authAgentID {
			writeBlockedError(w, http.StatusForbidden, "AGENT_IDENTITY_SPOOFING", "tx_id belongs to a different agent")
			return
		}
		if capErr := s.store.CheckCapability(authAgentID, owner.MissionID, auth.CapabilityPaymentsCreate, s.nowFn()); capErr != nil {
			writeBlockedError(w, http.StatusForbidden, capErr.Code, capErr.Message)
			return
		}
	}

	dispatchResp, err := s.worker.Dispatch(authAgentID, rawToken, txID)
	if err != nil {
		s.logger.Printf("worker dispatch error: tx_id=%s agent_id=%s err=%v", txID, authAgentID, err)
		writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; no provider dispatch attempted")
		return
	}

	s.logger.Printf("dispatch result: tx_id=%s agent_id=%s outcome=%s provider_calls=%d", txID, authAgentID, dispatchResp.Outcome, dispatchResp.ProviderCallsReceived)
	writeJSON(w, http.StatusOK, dispatchResp)
}
