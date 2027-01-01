package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kynex/gateway/internal/audit"
	"github.com/kynex/gateway/internal/auth"
	"github.com/kynex/gateway/internal/crypto"
	"github.com/kynex/gateway/internal/db"
	"github.com/kynex/gateway/internal/evidence"
	"github.com/kynex/gateway/internal/provider"
	"github.com/kynex/gateway/internal/tazama"
	pgwebauthn "github.com/kynex/gateway/internal/webauthn"
	"github.com/kynex/gateway/internal/worker"
)

const (
	maxRequestBodyBytes  = 1 << 20 // 1 MiB
	maxDispatchBodyBytes = 4096
	defaultAgentSigSkew  = 60 * time.Second
	headerAgentID        = "X-Kynex-Agent-Id"
	headerKeyID          = "X-Kynex-Key-Id"
	headerTimestamp      = "X-Kynex-Timestamp"
	headerNonce          = "X-Kynex-Nonce"
	headerSignature      = "X-Kynex-Signature"
)

var (
	validKeyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)
	validNonceRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
)

// EvidenceStore provides durable, owner-scoped VPEB payment evidence retrieval and readiness checks.
// Implemented by *db.PostgresRepository without introducing any additional database or pool.
type EvidenceStore interface {
	GetEvidenceByPermitOrTx(ctx context.Context, id string) (*db.StoredEvidenceBundleData, error)
	ListEvidenceForUser(ctx context.Context, filter evidence.ExportFilter) ([]db.StoredEvidenceBundleData, error)
	CheckEvidenceStoreReady(ctx context.Context) error
}

// Options configures optional Batch 1 & Batch 2 cryptographic, WebAuthn, provider, audit, and hardening settings.
type Options struct {
	KeyManager      *crypto.KeyManager
	WebAuthn        *pgwebauthn.Service
	AgentSigMaxSkew time.Duration
	NowFunc         func() time.Time
	Provider        provider.Provider
	RiskEvaluator   tazama.Evaluator
	ArenaExecutor   ArenaExecutor
	AnchorService   *audit.AnchorService
	AuditVerifier   *audit.Verifier
	EvidenceStore   EvidenceStore
	EvidenceSigner  *evidence.EvidenceSigner
	EvidenceJournal *evidence.FileJournalStore
	Security        SecurityConfig
}

// Server exposes KYNEX HTTP endpoints backed by one persistent Rust worker
// and authoritative PostgreSQL enforcement storage when configured.
type Server struct {
	store           auth.Backend
	durable         *db.PostgresRepository
	evidenceStore   EvidenceStore
	worker          *worker.Client
	provider        provider.Provider
	riskEvaluator   tazama.Evaluator
	arenaExecutor   ArenaExecutor
	anchor          *audit.AnchorService
	auditVerifier   *audit.Verifier
	evidenceSigner  *evidence.EvidenceSigner
	evidenceJournal *evidence.FileJournalStore
	activityHub     *activityHub
	secCfg          SecurityConfig
	km              *crypto.KeyManager
	webauthn        *pgwebauthn.Service
	agentSigMaxSkew time.Duration
	logger          *log.Logger
	mux             *http.ServeMux
	nowFn           func() time.Time
}

func defaultDevKeyManager() (*crypto.KeyManager, error) {
	agentRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeAgentAuth, "dev-ephemeral-agent-auth", 1)
	if err != nil {
		return nil, err
	}
	approvalRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeApprovalSign, "dev-ephemeral-approval", 1)
	if err != nil {
		return nil, err
	}
	permitRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposePermitSign, "dev-ephemeral-permit", 1)
	if err != nil {
		return nil, err
	}
	encRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeDataEncryption, "dev-ephemeral-data-enc", 1)
	if err != nil {
		return nil, err
	}
	return &crypto.KeyManager{
		Mode:              crypto.ModeDevelopment,
		AgentAuthKeys:     agentRing,
		ApprovalSignKeys:  approvalRing,
		PermitSignKeys:    permitRing,
		DataEncryptionKey: encRing,
	}, nil
}

// NewWithOptions constructs the HTTP gateway server with explicit cryptographic and WebAuthn services.
func NewWithOptions(store auth.Backend, workerClient *worker.Client, logger *log.Logger, opts Options) (*Server, error) {
	if store == nil {
		return nil, errors.New("auth backend must not be nil")
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	km := opts.KeyManager
	if km == nil {
		var err error
		km, err = defaultDevKeyManager()
		if err != nil {
			return nil, err
		}
	}
	waSvc := opts.WebAuthn
	if waSvc == nil {
		var err error
		waCfg := pgwebauthn.Config{
			RPID:          "localhost",
			RPDisplayName: "KYNEX",
			RPOrigins:     []string{"http://localhost:5173", "http://127.0.0.1:5173"},
			SessionTTL:    10 * time.Minute,
			ChallengeTTL:  3 * time.Minute,
		}
		waSvc, err = pgwebauthn.NewService(waCfg, store, km)
		if err != nil {
			return nil, err
		}
	}
	maxSkew := opts.AgentSigMaxSkew
	if maxSkew <= 0 {
		maxSkew = defaultAgentSigSkew
	}
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var durable *db.PostgresRepository
	if pg, ok := store.(*db.PostgresRepository); ok {
		durable = pg
	}
	evidenceStore := opts.EvidenceStore
	if evidenceStore == nil && durable != nil {
		evidenceStore = durable
	}
	prov := opts.Provider
	if prov == nil {
		prov = provider.NewMockProvider(provider.ModeApprove)
	}

	s := &Server{
		store:           store,
		durable:         durable,
		evidenceStore:   evidenceStore,
		worker:          workerClient,
		provider:        prov,
		riskEvaluator:   opts.RiskEvaluator,
		arenaExecutor:   opts.ArenaExecutor,
		anchor:          opts.AnchorService,
		auditVerifier:   opts.AuditVerifier,
		evidenceSigner:  opts.EvidenceSigner,
		evidenceJournal: opts.EvidenceJournal,
		activityHub:     newActivityHub(),
		secCfg:          opts.Security,
		km:              km,
		webauthn:        waSvc,
		agentSigMaxSkew: maxSkew,
		logger:          logger,
		mux:             http.NewServeMux(),
		nowFn:           nowFn,
	}
	s.registerRoutes()
	return s, nil
}

// New constructs the HTTP gateway mux with default development ephemeral keys and WebAuthn config.
func New(store auth.Backend, workerClient *worker.Client, logger *log.Logger) *Server {
	s, err := NewWithOptions(store, workerClient, logger, Options{})
	if err != nil {
		panic("server.New failed to initialize defaults: " + err.Error())
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return s.wrapMiddleware(s.mux)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Agent registration, Ed25519 key lifecycle (admin-only), consumer listing, and capability grants (admin or mission owner).
	s.mux.HandleFunc("GET /v1/agents", s.handleListConsumerAgents)
	s.mux.HandleFunc("POST /v1/agents/register", s.handleRegisterAgent)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/keys", s.handleAddAgentKey)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/keys/rotate", s.handleRotateAgentKey)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/keys/{key_id}/revoke", s.handleRevokeAgentKey)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/capabilities/grant", s.handleGrantCapability)
	s.mux.HandleFunc("POST /v1/agents/{agent_id}/capabilities/revoke", s.handleRevokeCapability)

	// Trusted merchant & key registry (consumer read-only list; mutations and key details admin-only).
	s.mux.HandleFunc("GET /v1/merchants", s.handleListConsumerMerchants)
	s.mux.HandleFunc("POST /v1/merchants", s.handleCreateMerchant)
	s.mux.HandleFunc("GET /v1/merchants/{merchant_id}", s.handleGetMerchant)
	s.mux.HandleFunc("POST /v1/merchants/{merchant_id}/ap2-key", s.handleUpdateMerchantAP2Key)
	s.mux.HandleFunc("POST /v1/merchants/{merchant_id}/keys", s.handleAddMerchantKey)
	s.mux.HandleFunc("POST /v1/merchants/{merchant_id}/keys/rotate", s.handleRotateMerchantKey)
	s.mux.HandleFunc("POST /v1/merchants/{merchant_id}/keys/{key_id}/revoke", s.handleRevokeMerchantKey)

	// Mission lifecycle, versioning, and transaction approvals (human user session, owner-enforced).
	s.mux.HandleFunc("POST /v1/missions", s.handleCreateMission)
	s.mux.HandleFunc("GET /v1/missions", s.handleListMissions)
	s.mux.HandleFunc("GET /v1/missions/{mission_id}", s.handleGetMission)
	s.mux.HandleFunc("PATCH /v1/missions/{mission_id}", s.handleModifyMission)
	s.mux.HandleFunc("POST /v1/missions/{mission_id}/approve", s.handleApproveMission)
	s.mux.HandleFunc("POST /v1/missions/{mission_id}/pause", s.handlePauseMission)
	s.mux.HandleFunc("POST /v1/missions/{mission_id}/resume", s.handleResumeMission)
	s.mux.HandleFunc("POST /v1/missions/{mission_id}/revoke", s.handleRevokeMission)
	s.mux.HandleFunc("POST /v1/missions/{mission_id}/approvals", s.handleCreateTxApproval)

	// Payment authorization, dispatch, capture, listing, cancellation, inspection, and reconciliation.
	s.mux.HandleFunc("GET /v1/payments", s.handleListPayments)
	s.mux.HandleFunc("GET /v1/payments/stream", s.handleStreamPayments)
	s.mux.HandleFunc("POST /v1/payments/authorize", s.handleAuthorizePayment)
	s.mux.HandleFunc("POST /v1/payments/ap2/execute", s.handleExecuteAP2Payment)
	s.mux.HandleFunc("POST /v1/payments/{tx_id}/ap2/receipt", s.handleRecordAP2Receipt)
	s.mux.HandleFunc("POST /v1/payments/{tx_id}/dispatch", s.handleDispatchPayment)
	s.mux.HandleFunc("POST /v1/payments/{tx_id}/capture", s.handleCapturePayment)
	s.mux.HandleFunc("POST /v1/payments/{tx_id}/cancel", s.handleCancelPayment)
	s.mux.HandleFunc("GET /v1/payments/{tx_id}", s.handleGetPaymentAttempt)
	s.mux.HandleFunc("POST /v1/payments/{tx_id}/reconcile", s.handleReconcilePayment)

	// Verifiable Payment Evidence Bundle (VPEB v1) — user-authenticated & owner-scoped.
	s.mux.HandleFunc("GET /v1/permits/{permit_id}/evidence", s.handleGetPermitEvidence)
	s.mux.HandleFunc("GET /v1/payments/{tx_id}/evidence", s.handleGetPaymentEvidence)
	s.mux.HandleFunc("GET /v1/evidence/export", s.handleExportEvidence)

	// Tamper-evident audit verification and checkpoint anchoring (admin-only).
	s.mux.HandleFunc("POST /v1/audit/checkpoints", s.handleCreateAuditCheckpoint)
	s.mux.HandleFunc("GET /v1/audit/verify", s.handleVerifyAuditChain)

	// Batch 3: External Tazama v4.0.0 risk health & admin-only Attack Arena.
	s.mux.HandleFunc("GET /v1/risk/health", s.handleRiskHealth)
	s.mux.HandleFunc("GET /v1/arena/scenarios", s.handleListArenaScenarios)
	s.mux.HandleFunc("POST /v1/arena/runs", s.handleRunArena)
	s.mux.HandleFunc("GET /v1/arena/runs", s.handleListArenaRuns)
	s.mux.HandleFunc("GET /v1/arena/runs/{run_id}", s.handleGetArenaRun)

	// WebAuthn/passkey and cookie-less short-lived bearer sessions (human users only).
	s.mux.HandleFunc("GET /v1/auth/enrollment/status", s.handleGetEnrollmentStatus)
	s.mux.HandleFunc("POST /v1/auth/webauthn/register/begin", s.handleWebAuthnRegisterBegin)
	s.mux.HandleFunc("POST /v1/auth/webauthn/register/finish", s.handleWebAuthnRegisterFinish)
	s.mux.HandleFunc("POST /v1/auth/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	s.mux.HandleFunc("POST /v1/auth/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	s.mux.HandleFunc("GET /v1/auth/session", s.handleGetSession)
	s.mux.HandleFunc("POST /v1/auth/session/rotate", s.handleRotateSession)
	s.mux.HandleFunc("POST /v1/auth/session/logout", s.handleLogoutSession)
	s.mux.HandleFunc("GET /v1/auth/webauthn/credentials", s.handleListWebAuthnCredentials)
	s.mux.HandleFunc("POST /v1/auth/webauthn/credentials/{credential_id}/revoke", s.handleRevokeWebAuthnCredential)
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

func readBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, errors.New("failed to read request body or body exceeds limit")
	}
	return body, nil
}

func decodeStrictJSONBytes(body []byte, dst any) error {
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

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body, err := readBoundedBody(w, r, maxRequestBodyBytes)
	if err != nil {
		return err
	}
	return decodeStrictJSONBytes(body, dst)
}

func decodeEmptyOrEmptyObjectBytes(body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return errors.New("request body must be empty or {}")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	if len(obj) != 0 {
		return errors.New("request body must not supply permits, decisions, timestamps, or unknown fields")
	}
	return nil
}

func decodeEmptyOrEmptyObject(w http.ResponseWriter, r *http.Request) error {
	body, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		return err
	}
	return decodeEmptyOrEmptyObjectBytes(body)
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	token, ok := extractBearerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AUTH", "missing or malformed Authorization Bearer token")
		return false
	}
	isAdmin, isNonAdmin := s.store.VerifyAdmin(token)
	if isAdmin {
		return true
	}
	if isNonAdmin {
		writeError(w, http.StatusForbidden, "ADMIN_AUTHORITY_REQUIRED", "agents and user sessions are prohibited from performing administrative actions")
		return false
	}
	writeError(w, http.StatusUnauthorized, "INVALID_ADMIN_CREDENTIAL", "invalid administrative bearer token")
	return false
}

func (s *Server) requireUserSession(w http.ResponseWriter, r *http.Request) (*auth.AuthenticatedSession, bool) {
	token, ok := extractBearerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AUTH", "missing or malformed Authorization Bearer session token")
		return nil, false
	}
	// Strictly reject admin tokens and agent bearer tokens on human user endpoints.
	if isAdmin, _ := s.store.VerifyAdmin(token); isAdmin {
		writeError(w, http.StatusForbidden, "USER_SESSION_REQUIRED", "administrative token cannot be used as a user session")
		return nil, false
	}
	if _, _, _, isAgent := s.store.AuthenticateAgentBearer(r.Context(), token); isAgent {
		writeError(w, http.StatusForbidden, "USER_SESSION_REQUIRED", "agent credential cannot be used as a user session")
		return nil, false
	}
	sess, err := s.webauthn.AuthenticateSession(r.Context(), token)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrSessionExpired):
			writeError(w, http.StatusUnauthorized, "SESSION_EXPIRED", "user session has expired")
		case errors.Is(err, auth.ErrSessionRevoked):
			writeError(w, http.StatusUnauthorized, "SESSION_REVOKED", "user session has been revoked")
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, "USER_INACTIVE", "user account is not active")
		case errors.Is(err, auth.ErrSessionNotFound):
			writeError(w, http.StatusUnauthorized, "INVALID_SESSION", "invalid or unrecognized user session bearer token")
		default:
			if s.durable != nil {
				if _, dbErr := s.store.HealthCheck(r.Context()); dbErr != nil {
					writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable; failing closed")
					return nil, false
				}
			}
			writeError(w, http.StatusUnauthorized, "INVALID_SESSION", "invalid or unrecognized user session bearer token")
		}
		return nil, false
	}
	return sess, true
}

func (s *Server) requireAgent(w http.ResponseWriter, r *http.Request, rawBody []byte) (agentID string, workerToken string, ok bool) {
	sigAgentID := strings.TrimSpace(r.Header.Get(headerAgentID))
	sigKeyID := strings.TrimSpace(r.Header.Get(headerKeyID))
	sigTSRaw := strings.TrimSpace(r.Header.Get(headerTimestamp))
	sigNonce := strings.TrimSpace(r.Header.Get(headerNonce))
	sigValue := strings.TrimSpace(r.Header.Get(headerSignature))

	anyEd25519 := sigAgentID != "" || sigKeyID != "" || sigTSRaw != "" || sigNonce != "" || sigValue != ""
	if anyEd25519 {
		if sigAgentID == "" || sigKeyID == "" || sigTSRaw == "" || sigNonce == "" || sigValue == "" {
			writeBlockedError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AGENT_SIGNATURE", "all five X-Kynex-* Ed25519 signature headers are required")
			return "", "", false
		}
		tsUnix, err := strconv.ParseInt(sigTSRaw, 10, 64)
		if err != nil {
			writeBlockedError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AGENT_SIGNATURE", "invalid X-Kynex-Timestamp integer")
			return "", "", false
		}
		now := s.nowFn().UTC()
		maxSkewSecs := int64(s.agentSigMaxSkew.Seconds())
		if maxSkewSecs <= 0 {
			maxSkewSecs = 60
		}
		diff := now.Unix() - tsUnix
		if diff < 0 {
			diff = -diff
		}
		if diff > maxSkewSecs {
			writeBlockedError(w, http.StatusUnauthorized, "AGENT_REQUEST_TIMESTAMP_OUT_OF_WINDOW", "request timestamp is outside the allowed clock skew window")
			return "", "", false
		}
		if !validNonceRe.MatchString(sigNonce) {
			writeBlockedError(w, http.StatusUnauthorized, "INVALID_AGENT_NONCE", "nonce must match ^[A-Za-z0-9._:-]{8,128}$")
			return "", "", false
		}

		agentIdent, keyRec, err := s.store.GetAgentAndKey(r.Context(), sigAgentID, sigKeyID)
		if err != nil {
			if errors.Is(err, auth.ErrAgentNotFound) || errors.Is(err, auth.ErrAgentKeyNotFound) {
				writeBlockedError(w, http.StatusUnauthorized, "AGENT_AUTHENTICATION_FAILED", "unknown agent or signing key")
				return "", "", false
			}
			writeBlockedError(w, http.StatusServiceUnavailable, "AUTH_STORE_UNAVAILABLE", "authentication store unavailable; failing closed")
			return "", "", false
		}
		if agentIdent.Status != "ACTIVE" {
			writeBlockedError(w, http.StatusUnauthorized, "AGENT_REVOKED", "agent is not active")
			return "", "", false
		}
		if keyRec == nil || keyRec.Status != "ACTIVE" {
			writeBlockedError(w, http.StatusUnauthorized, "AGENT_KEY_REVOKED", "agent signing key is revoked")
			return "", "", false
		}
		if keyRec.ExpiresAt != nil && !now.Before(*keyRec.ExpiresAt) {
			writeBlockedError(w, http.StatusUnauthorized, "AGENT_KEY_EXPIRED", "agent signing key has expired")
			return "", "", false
		}

		payload := crypto.NewAgentHTTPSigPayload(
			sigAgentID,
			sigKeyID,
			tsUnix,
			sigNonce,
			r.Method,
			r.URL.RequestURI(),
			r.Header.Get("Content-Type"),
			rawBody,
		)
		if err := crypto.VerifyAgentHTTPRequest(ed25519.PublicKey(keyRec.PublicKeyBytes), payload, sigValue); err != nil {
			writeBlockedError(w, http.StatusUnauthorized, "INVALID_AGENT_SIGNATURE", "Ed25519 request signature verification failed")
			return "", "", false
		}

		consumed, err := s.store.ConsumeAgentNonce(r.Context(), auth.NonceRecord{
			AgentID:          sigAgentID,
			KeyID:            sigKeyID,
			Nonce:            sigNonce,
			HTTPMethod:       strings.ToUpper(r.Method),
			RequestPath:      r.URL.RequestURI(),
			BodySHA256:       sha256.Sum256(rawBody),
			RequestTimestamp: time.Unix(tsUnix, 0).UTC(),
			ExpiresAt:        now.Add(2*s.agentSigMaxSkew + 5*time.Minute),
		})
		if err != nil {
			writeBlockedError(w, http.StatusServiceUnavailable, "AUTH_STORE_UNAVAILABLE", "failed to persist request nonce; failing closed")
			return "", "", false
		}
		if !consumed {
			writeBlockedError(w, http.StatusConflict, "AGENT_REQUEST_REPLAY_DETECTED", "signed request nonce has already been used")
			return "", "", false
		}

		return sigAgentID, s.km.DeriveInternalWorkerAgentToken(sigAgentID), true
	}

	// No Ed25519 headers presented.
	if s.km.Mode == crypto.ModeProduction {
		writeBlockedError(w, http.StatusUnauthorized, "ED25519_SIGNATURE_REQUIRED", "production mode requires Ed25519 signed agent HTTP requests")
		return "", "", false
	}

	token, hasToken := extractBearerToken(r)
	if !hasToken {
		writeBlockedError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AUTH", "missing or malformed Authorization Bearer token")
		return "", "", false
	}
	agentIdent, isNonAgent, errCode, authenticated := s.store.AuthenticateAgentBearer(r.Context(), token)
	if isNonAgent {
		writeBlockedError(w, http.StatusForbidden, "AGENT_CREDENTIAL_REQUIRED", "non-agent token cannot submit agent payment requests")
		return "", "", false
	}
	if !authenticated {
		if errCode == "" {
			errCode = "AGENT_AUTHENTICATION_FAILED"
		}
		status := http.StatusUnauthorized
		if errCode == "DATABASE_UNAVAILABLE" || errCode == "AUTH_STORE_UNAVAILABLE" {
			status = http.StatusServiceUnavailable
		}
		writeBlockedError(w, status, errCode, "invalid or unregistered agent bearer token")
		return "", "", false
	}
	if agentIdent.RequireEd25519 {
		writeBlockedError(w, http.StatusUnauthorized, "ED25519_SIGNATURE_REQUIRED", "this agent requires Ed25519 signed HTTP requests")
		return "", "", false
	}
	return agentIdent.AgentID, token, true
}

func (s *Server) evidenceStoreReadiness(ctx context.Context) (status string, backend string) {
	if s.evidenceStore != nil {
		err := s.evidenceStore.CheckEvidenceStoreReady(ctx)
		if err == nil {
			return "ready", "postgresql"
		}
		if errors.Is(err, db.ErrEvidenceSchemaMissing) {
			return "schema_missing", "postgresql"
		}
		return "unavailable", "postgresql"
	}
	if s.evidenceJournal != nil {
		return "ready", "file_journal"
	}
	return "unconfigured", "none"
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	evStatus, evBackend := s.evidenceStoreReadiness(r.Context())
	dbStatus, dbErr := s.store.HealthCheck(r.Context())
	if dbErr != nil || dbStatus == "unavailable" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"gateway_status":         "degraded",
			"gateway_pid":            os.Getpid(),
			"database_status":        "unavailable",
			"evidence_store_status":  evStatus,
			"evidence_store_backend": evBackend,
			"error_code":             "DATABASE_UNAVAILABLE",
		})
		return
	}
	health, err := s.worker.Health()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"gateway_status":         "degraded",
			"gateway_pid":            os.Getpid(),
			"database_status":        dbStatus,
			"evidence_store_status":  evStatus,
			"evidence_store_backend": evBackend,
			"worker_status":          "unavailable",
			"error_code":             "WORKER_UNAVAILABLE",
		})
		return
	}
	payload := map[string]any{
		"gateway_status":         "ok",
		"gateway_pid":            os.Getpid(),
		"database_status":        dbStatus,
		"evidence_store_status":  evStatus,
		"evidence_store_backend": evBackend,
		"worker_status":          health.Status,
		"worker":                 health,
	}
	if s.riskEvaluator != nil {
		rs := s.riskEvaluator.Health(r.Context())
		payload["risk_status"] = rs.Status
		payload["risk"] = rs
	}
	writeJSON(w, http.StatusOK, payload)
}

type registerAgentRequestDTO struct {
	AgentID               string          `json:"agent_id"`
	DisplayName           string          `json:"display_name"`
	RequestedCapabilities []string        `json:"requested_capabilities"`
	AP2PublicJWK          json.RawMessage `json:"ap2_public_jwk,omitempty"`
	Ed25519PublicKey      string          `json:"ed25519_public_key,omitempty"`
	Ed25519KeyID          string          `json:"ed25519_key_id,omitempty"`
	RequireEd25519        *bool           `json:"require_ed25519,omitempty"`
}

func (s *Server) handleListConsumerAgents(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	agents, err := pg.ListAgentsForConsumer(r.Context(), sess.User.ID, s.nowFn())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to list registered agents")
		return
	}
	if agents == nil {
		agents = []db.ConsumerAgentView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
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
	if err := s.store.ValidateNewAgent(r.Context(), req.AgentID, req.DisplayName, req.RequestedCapabilities); err != nil {
		status := http.StatusBadRequest
		code := "INVALID_AGENT_REGISTRATION"
		if errors.Is(err, auth.ErrAgentAlreadyExists) {
			status = http.StatusConflict
			code = "AGENT_ALREADY_EXISTS"
		}
		writeError(w, status, code, err.Error())
		return
	}

	if strings.TrimSpace(req.Ed25519PublicKey) != "" {
		pubKey, err := crypto.DecodeEd25519PublicKey(req.Ed25519PublicKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", err.Error())
			return
		}
		keyID := strings.TrimSpace(req.Ed25519KeyID)
		if keyID != "" && !validKeyIDRe.MatchString(keyID) {
			writeError(w, http.StatusBadRequest, "INVALID_KEY_ID", "ed25519_key_id must match ^[A-Za-z0-9._-]{3,64}$")
			return
		}
		if keyID == "" {
			keyID = req.AgentID + "-ed25519-v1"
		}

		requireEd25519 := true
		if s.km.Mode != crypto.ModeProduction && req.RequireEd25519 != nil {
			requireEd25519 = *req.RequireEd25519
		}

		workerToken := s.km.DeriveInternalWorkerAgentToken(req.AgentID)
		if _, err := s.worker.RegisterAgent(req.AgentID, workerToken, req.AP2PublicJWK); err != nil {
			if errors.Is(err, worker.ErrWorkerUnavailable) {
				writeError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable")
				return
			}
			writeError(w, http.StatusBadGateway, "WORKER_REGISTRATION_FAILED", err.Error())
			return
		}

		rec, keyRec, err := s.store.RegisterAgent(r.Context(), auth.RegisterAgentParams{
			AgentID:               req.AgentID,
			DisplayName:           strings.TrimSpace(req.DisplayName),
			RequestedCapabilities: req.RequestedCapabilities,
			TokenHash:             nil,
			RequireEd25519:        requireEd25519,
			AP2PublicJWK:          req.AP2PublicJWK,
			InitialKeyID:          keyID,
			InitialPublicKey:      pubKey,
			RegisteredAt:          s.nowFn(),
		})
		if err != nil {
			status := http.StatusConflict
			code := "AGENT_ALREADY_EXISTS"
			if errors.Is(err, auth.ErrAgentKeyAlreadyExists) {
				code = "AGENT_KEY_ALREADY_EXISTS"
			}
			writeError(w, status, code, err.Error())
			return
		}

		s.logger.Printf("agent registered (ed25519): agent_id=%s key_id=%s caps=%v", rec.AgentID, keyRec.KeyID, rec.RequestedCapabilities)
		writeJSON(w, http.StatusCreated, map[string]any{
			"agent_id":                      rec.AgentID,
			"display_name":                  rec.DisplayName,
			"requested_capabilities":        rec.RequestedCapabilities,
			"registered_at":                 rec.RegisteredAt,
			"auth_mode":                     "ED25519",
			"require_ed25519":               rec.RequireEd25519,
			"key_id":                        keyRec.KeyID,
			"key_version":                   keyRec.KeyVersion,
			"public_key_fingerprint_sha256": hex.EncodeToString(keyRec.PublicKeyFingerprint[:]),
			"capability_status":             "NONE_GRANTED_YET",
		})
		return
	}

	// No Ed25519 public key supplied.
	if s.km.Mode == crypto.ModeProduction {
		writeError(w, http.StatusBadRequest, "ED25519_PUBLIC_KEY_REQUIRED", "production mode requires ed25519_public_key when registering an agent")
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

	rec, _, err := s.store.RegisterAgent(r.Context(), auth.RegisterAgentParams{
		AgentID:               req.AgentID,
		DisplayName:           strings.TrimSpace(req.DisplayName),
		RequestedCapabilities: req.RequestedCapabilities,
		TokenHash:             &tokenHash,
		RequireEd25519:        false,
		AP2PublicJWK:          req.AP2PublicJWK,
		RegisteredAt:          s.nowFn(),
	})
	if err != nil {
		writeError(w, http.StatusConflict, "AGENT_ALREADY_EXISTS", err.Error())
		return
	}

	s.logger.Printf("agent registered (dev bearer): agent_id=%s caps=%v", rec.AgentID, rec.RequestedCapabilities)

	writeJSON(w, http.StatusCreated, map[string]any{
		"agent_id":               rec.AgentID,
		"display_name":           rec.DisplayName,
		"requested_capabilities": rec.RequestedCapabilities,
		"registered_at":          rec.RegisteredAt,
		"agent_credential":       rawToken,
		"credential_note":        "Returned once. KYNEX stores only its SHA-256 hash in the gateway and an HMAC tag in Rust.",
		"capability_status":      "NONE_GRANTED_YET",
	})
}

type addAgentKeyRequestDTO struct {
	KeyID            string `json:"key_id"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
}

func (s *Server) handleAddAgentKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	agentID := r.PathValue("agent_id")
	var req addAgentKeyRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	keyID := strings.TrimSpace(req.KeyID)
	if !validKeyIDRe.MatchString(keyID) {
		writeError(w, http.StatusBadRequest, "INVALID_KEY_ID", "key_id must match ^[A-Za-z0-9._-]{3,64}$")
		return
	}
	pubKey, err := crypto.DecodeEd25519PublicKey(req.Ed25519PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", err.Error())
		return
	}
	// Ensure the worker knows this agent under its internal Ed25519 binding token.
	workerToken := s.km.DeriveInternalWorkerAgentToken(agentID)
	if _, err := s.worker.RegisterAgent(agentID, workerToken, nil); err != nil && !errors.Is(err, worker.ErrWorkerUnavailable) {
		writeError(w, http.StatusBadGateway, "WORKER_REGISTRATION_FAILED", err.Error())
		return
	}
	keyRec, err := s.store.AddAgentKey(r.Context(), agentID, keyID, pubKey, s.nowFn())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAgentNotFound):
			writeError(w, http.StatusNotFound, "AGENT_NOT_FOUND", err.Error())
		case errors.Is(err, auth.ErrAgentKeyAlreadyExists):
			writeError(w, http.StatusConflict, "AGENT_KEY_ALREADY_EXISTS", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "KEY_REGISTRATION_FAILED", err.Error())
		}
		return
	}
	s.logger.Printf("agent key added: agent_id=%s key_id=%s version=%d", agentID, keyRec.KeyID, keyRec.KeyVersion)
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent_id":                      keyRec.AgentID,
		"key_id":                        keyRec.KeyID,
		"key_version":                   keyRec.KeyVersion,
		"algorithm":                     keyRec.Algorithm,
		"status":                        keyRec.Status,
		"public_key_fingerprint_sha256": hex.EncodeToString(keyRec.PublicKeyFingerprint[:]),
		"created_at":                    keyRec.CreatedAt,
	})
}

type rotateAgentKeyRequestDTO struct {
	OldKeyID            string `json:"old_key_id"`
	NewKeyID            string `json:"new_key_id"`
	NewEd25519PublicKey string `json:"new_ed25519_public_key"`
}

func (s *Server) handleRotateAgentKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	agentID := r.PathValue("agent_id")
	var req rotateAgentKeyRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	oldKeyID := strings.TrimSpace(req.OldKeyID)
	newKeyID := strings.TrimSpace(req.NewKeyID)
	if !validKeyIDRe.MatchString(oldKeyID) || !validKeyIDRe.MatchString(newKeyID) {
		writeError(w, http.StatusBadRequest, "INVALID_KEY_ID", "old_key_id and new_key_id must match ^[A-Za-z0-9._-]{3,64}$")
		return
	}
	newPub, err := crypto.DecodeEd25519PublicKey(req.NewEd25519PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", err.Error())
		return
	}
	keyRec, err := s.store.RotateAgentKey(r.Context(), agentID, oldKeyID, newKeyID, newPub, s.nowFn())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAgentNotFound):
			writeError(w, http.StatusNotFound, "AGENT_NOT_FOUND", err.Error())
		case errors.Is(err, auth.ErrAgentKeyNotFound):
			writeError(w, http.StatusNotFound, "AGENT_KEY_NOT_FOUND", err.Error())
		case errors.Is(err, auth.ErrAgentKeyRevoked):
			writeError(w, http.StatusConflict, "AGENT_KEY_REVOKED", err.Error())
		case errors.Is(err, auth.ErrAgentKeyAlreadyExists):
			writeError(w, http.StatusConflict, "AGENT_KEY_ALREADY_EXISTS", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "KEY_ROTATION_FAILED", err.Error())
		}
		return
	}
	s.logger.Printf("agent key rotated: agent_id=%s old_key_id=%s new_key_id=%s version=%d", agentID, oldKeyID, keyRec.KeyID, keyRec.KeyVersion)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":                      keyRec.AgentID,
		"old_key_id":                    oldKeyID,
		"key_id":                        keyRec.KeyID,
		"key_version":                   keyRec.KeyVersion,
		"algorithm":                     keyRec.Algorithm,
		"status":                        keyRec.Status,
		"public_key_fingerprint_sha256": hex.EncodeToString(keyRec.PublicKeyFingerprint[:]),
		"created_at":                    keyRec.CreatedAt,
	})
}

type revokeAgentKeyRequestDTO struct {
	Reason string `json:"reason,omitempty"`
}

func (s *Server) handleRevokeAgentKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	agentID := r.PathValue("agent_id")
	keyID := r.PathValue("key_id")
	body, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	var req revokeAgentKeyRequestDTO
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSONBytes(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
	}
	keyRec, err := s.store.RevokeAgentKey(r.Context(), agentID, keyID, req.Reason, s.nowFn())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAgentNotFound):
			writeError(w, http.StatusNotFound, "AGENT_NOT_FOUND", err.Error())
		case errors.Is(err, auth.ErrAgentKeyNotFound):
			writeError(w, http.StatusNotFound, "AGENT_KEY_NOT_FOUND", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "KEY_REVOCATION_FAILED", err.Error())
		}
		return
	}
	s.logger.Printf("agent key revoked: agent_id=%s key_id=%s", agentID, keyRec.KeyID)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":      keyRec.AgentID,
		"key_id":        keyRec.KeyID,
		"key_version":   keyRec.KeyVersion,
		"status":        keyRec.Status,
		"revoked_at":    keyRec.RevokedAt,
		"revoke_reason": keyRec.RevokeReason,
	})
}

type grantCapabilityRequestDTO struct {
	MissionID        string `json:"mission_id"`
	Scope            string `json:"scope"`
	ExpiresInSeconds *int64 `json:"expires_in_seconds,omitempty"`
}

func (s *Server) handleGrantCapability(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agent_id")
	var req grantCapabilityRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if !s.requireAdminOrMissionOwner(w, r, req.MissionID) {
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
	agentID := r.PathValue("agent_id")
	var req revokeCapabilityRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if !s.requireAdminOrMissionOwner(w, r, req.MissionID) {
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

func (s *Server) requireAdminOrMissionOwner(w http.ResponseWriter, r *http.Request, missionID string) bool {
	token, ok := extractBearerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MISSING_OR_INVALID_AUTH", "missing or malformed Authorization Bearer token")
		return false
	}
	if isAdmin, _ := s.store.VerifyAdmin(token); isAdmin {
		return true
	}
	if s.durable != nil {
		if sess, err := s.webauthn.AuthenticateSession(r.Context(), token); err == nil {
			if _, err := s.durable.GetMissionForOwner(r.Context(), missionID, sess.User.ID); err == nil {
				return true
			} else if errors.Is(err, db.ErrForbidden) {
				writeError(w, http.StatusForbidden, "MISSION_OWNERSHIP_REQUIRED", "user does not own this mission")
				return false
			}
		}
	}
	writeError(w, http.StatusForbidden, "ADMIN_AUTHORITY_REQUIRED", "admin or mission owner authority is required")
	return false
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
	SellerQuote            json.RawMessage       `json:"seller_quote,omitempty"`
}

// permitSummary redacts hmac_tag_hex and explicitly states the permit is NOT settlement.
type permitSummary struct {
	PermitID              string `json:"permit_id"`
	TxID                  string `json:"tx_id"`
	MissionID             string `json:"mission_id"`
	MissionVersion        uint64 `json:"mission_version,omitempty"`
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
	rawBody, err := readBoundedBody(w, r, maxRequestBodyBytes)
	if err != nil {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_OR_FORBIDDEN_REQUEST", err.Error())
		return
	}

	authAgentID, workerToken, ok := s.requireAgent(w, r, rawBody)
	if !ok {
		return
	}

	var req authorizePaymentRequestDTO
	if err := decodeStrictJSONBytes(rawBody, &req); err != nil {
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
		status := http.StatusForbidden
		if capErr.Code == "DATABASE_UNAVAILABLE" {
			status = http.StatusServiceUnavailable
		}
		writeBlockedError(w, status, capErr.Code, capErr.Message)
		return
	}

	if s.durable != nil {
		s.handleAuthorizePaymentDurable(w, r, authAgentID, req)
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

	rustResp, err := s.worker.Authorize(authAgentID, workerToken, rustReq)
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
	rawBody, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		writeBlockedError(w, http.StatusBadRequest, "FORBIDDEN_OR_UNKNOWN_FIELD", err.Error())
		return
	}

	authAgentID, workerToken, ok := s.requireAgent(w, r, rawBody)
	if !ok {
		return
	}
	txID := r.PathValue("tx_id")
	if strings.TrimSpace(txID) == "" {
		writeBlockedError(w, http.StatusBadRequest, "INVALID_TX_ID", "tx_id is required")
		return
	}
	if err := decodeEmptyOrEmptyObjectBytes(rawBody); err != nil {
		writeBlockedError(w, http.StatusBadRequest, "FORBIDDEN_OR_UNKNOWN_FIELD", err.Error())
		return
	}

	if s.durable != nil {
		s.handleDispatchPaymentDurable(w, r, authAgentID, txID)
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

	dispatchResp, err := s.worker.Dispatch(authAgentID, workerToken, txID)
	if err != nil {
		s.logger.Printf("worker dispatch error: tx_id=%s agent_id=%s err=%v", txID, authAgentID, err)
		writeBlockedError(w, http.StatusServiceUnavailable, "WORKER_UNAVAILABLE", "rust authorization worker unavailable; no provider dispatch attempted")
		return
	}

	s.logger.Printf("dispatch result: tx_id=%s agent_id=%s outcome=%s provider_calls=%d", txID, authAgentID, dispatchResp.Outcome, dispatchResp.ProviderCallsReceived)
	writeJSON(w, http.StatusOK, dispatchResp)
}

// ── WebAuthn / Passkey & Cookie-less Bearer Session Endpoints ────────────────────────

func (s *Server) handleGetEnrollmentStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.webauthn.GetEnrollmentStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ENROLLMENT_STATUS_FAILED", "failed to check enrollment status")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

type webauthnRegisterBeginDTO struct {
	Username    string `json:"username,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
}

func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		// Authenticated path: strictly add another passkey to the signed-in user's own account.
		sess, ok := s.requireUserSession(w, r)
		if !ok {
			return
		}
		body, err := readBoundedBody(w, r, maxDispatchBodyBytes)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
		var req webauthnRegisterBeginDTO
		if len(bytes.TrimSpace(body)) > 0 {
			if err := decodeStrictJSONBytes(body, &req); err != nil {
				writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
				return
			}
		}
		if req.Username != "" && strings.TrimSpace(req.Username) != sess.User.Username {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "authenticated passkey registration is restricted to the signed-in user")
			return
		}
		res, err := s.webauthn.BeginAuthenticatedRegistration(r.Context(), sess.User.ID)
		if err != nil {
			if errors.Is(err, auth.ErrForbidden) {
				writeError(w, http.StatusForbidden, "USER_INACTIVE", "user account is not active")
				return
			}
			writeError(w, http.StatusInternalServerError, "WEBAUTHN_BEGIN_FAILED", "failed to start passkey registration")
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	var req webauthnRegisterBeginDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	res, err := s.webauthn.BeginRegistration(r.Context(), req.Username, req.DisplayName)
	if err != nil {
		switch {
		case errors.Is(err, pgwebauthn.ErrInvalidUsername), errors.Is(err, pgwebauthn.ErrInvalidDisplayName):
			writeError(w, http.StatusBadRequest, "INVALID_USER_INPUT", err.Error())
		case errors.Is(err, auth.ErrRegistrationClosed):
			writeError(w, http.StatusForbidden, "REGISTRATION_CLOSED", "initial account setup is complete; public account registration is disabled")
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, "USER_INACTIVE", "user account is not active")
		default:
			writeError(w, http.StatusInternalServerError, "WEBAUTHN_BEGIN_FAILED", "failed to start passkey registration")
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type webauthnFinishDTO struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

func (s *Server) writeWebAuthnFinishError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgwebauthn.ErrInvalidChallengeID):
		writeError(w, http.StatusBadRequest, "INVALID_CHALLENGE_ID", err.Error())
	case errors.Is(err, auth.ErrChallengeNotFound):
		writeError(w, http.StatusNotFound, "CHALLENGE_NOT_FOUND", "webauthn challenge not found")
	case errors.Is(err, auth.ErrChallengeConsumed):
		writeError(w, http.StatusConflict, "CHALLENGE_ALREADY_CONSUMED", "webauthn challenge has already been consumed")
	case errors.Is(err, auth.ErrChallengeExpired):
		writeError(w, http.StatusUnauthorized, "CHALLENGE_EXPIRED", "webauthn challenge has expired")
	case errors.Is(err, pgwebauthn.ErrRelyingPartyMismatch):
		writeError(w, http.StatusUnauthorized, "RP_ID_MISMATCH", err.Error())
	case errors.Is(err, pgwebauthn.ErrAuthenticatorCloneDetected):
		writeError(w, http.StatusUnauthorized, "AUTHENTICATOR_CLONE_WARNING", err.Error())
	case errors.Is(err, auth.ErrCredentialNotFound), errors.Is(err, auth.ErrCredentialRevoked):
		writeError(w, http.StatusUnauthorized, "CREDENTIAL_UNAVAILABLE", "passkey credential is unavailable or revoked")
	case errors.Is(err, auth.ErrConflict):
		writeError(w, http.StatusConflict, "CREDENTIAL_ALREADY_REGISTERED", "credential is already registered")
	case errors.Is(err, auth.ErrRegistrationClosed):
		writeError(w, http.StatusForbidden, "REGISTRATION_CLOSED", "initial account setup is complete; public account registration is disabled")
	case errors.Is(err, auth.ErrForbidden):
		writeError(w, http.StatusForbidden, "USER_INACTIVE", "user account is not active")
	default:
		writeError(w, http.StatusUnauthorized, "WEBAUTHN_VERIFICATION_FAILED", err.Error())
	}
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		sess, ok := s.requireUserSession(w, r)
		if !ok {
			return
		}
		var req webauthnFinishDTO
		if err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
		res, err := s.webauthn.FinishAuthenticatedRegistration(r.Context(), sess.User.ID, req.ChallengeID, req.Credential)
		if err != nil {
			s.writeWebAuthnFinishError(w, err)
			return
		}
		s.logger.Printf("webauthn additional passkey registered: user_id=%s credential_id=%s session_id=%s", res.User.ID, res.CredentialID, sess.Session.SessionID)
		writeJSON(w, http.StatusCreated, map[string]any{
			"user":          res.User,
			"credential_id": res.CredentialID,
			"session":       sess.Session,
			"auth_scheme":   "Bearer",
		})
		return
	}

	var req webauthnFinishDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	res, err := s.webauthn.FinishRegistration(r.Context(), req.ChallengeID, req.Credential)
	if err != nil {
		s.writeWebAuthnFinishError(w, err)
		return
	}
	s.logger.Printf("webauthn passkey registered: user_id=%s credential_id=%s session_id=%s", res.User.ID, res.CredentialID, res.Session.SessionID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":          res.User,
		"credential_id": res.CredentialID,
		"session":       res.Session,
		"session_token": res.SessionToken,
		"auth_scheme":   "Bearer",
	})
}

type webauthnLoginBeginDTO struct {
	Username string `json:"username"`
}

func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req webauthnLoginBeginDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	res, err := s.webauthn.BeginAuthentication(r.Context(), req.Username)
	if err != nil {
		switch {
		case errors.Is(err, pgwebauthn.ErrInvalidUsername):
			writeError(w, http.StatusBadRequest, "INVALID_USER_INPUT", err.Error())
		case errors.Is(err, auth.ErrUserNotFound), errors.Is(err, auth.ErrCredentialNotFound):
			writeError(w, http.StatusUnauthorized, "AUTHENTICATION_FAILED", "no active passkey found for user")
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, "USER_INACTIVE", "user account is not active")
		default:
			writeError(w, http.StatusInternalServerError, "WEBAUTHN_BEGIN_FAILED", "failed to start passkey authentication")
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req webauthnFinishDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	res, err := s.webauthn.FinishAuthentication(r.Context(), req.ChallengeID, req.Credential)
	if err != nil {
		s.writeWebAuthnFinishError(w, err)
		return
	}
	s.logger.Printf("webauthn passkey login: user_id=%s credential_id=%s session_id=%s", res.User.ID, res.CredentialID, res.Session.SessionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":          res.User,
		"credential_id": res.CredentialID,
		"session":       res.Session,
		"session_token": res.SessionToken,
		"auth_scheme":   "Bearer",
	})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, sess.Session)
}

func (s *Server) handleRotateSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	if err := decodeEmptyOrEmptyObject(w, r); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	newView, newToken, err := s.webauthn.RotateSession(r.Context(), &sess.Session)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ROTATION_FAILED", "failed to rotate session")
		return
	}
	s.logger.Printf("user session rotated: user_id=%s old_session_id=%s new_session_id=%s", sess.User.ID, sess.Session.SessionID, newView.SessionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"session":       newView,
		"session_token": newToken,
		"auth_scheme":   "Bearer",
	})
}

func (s *Server) handleLogoutSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	if err := decodeEmptyOrEmptyObject(w, r); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := s.webauthn.RevokeSession(r.Context(), sess.Session.SessionID, sess.User.ID, "logout"); err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_REVOCATION_FAILED", "failed to revoke session")
		return
	}
	s.logger.Printf("user session revoked: user_id=%s session_id=%s", sess.User.ID, sess.Session.SessionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked":    true,
		"session_id": sess.Session.SessionID,
	})
}

func (s *Server) handleListWebAuthnCredentials(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	creds, err := s.webauthn.ListCredentials(r.Context(), sess.User.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CREDENTIAL_LIST_FAILED", "failed to list credentials")
		return
	}
	if creds == nil {
		creds = []auth.WebAuthnCredentialRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"credentials": creds,
	})
}

type revokeCredentialDTO struct {
	Reason string `json:"reason,omitempty"`
}

func (s *Server) handleRevokeWebAuthnCredential(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	credID := strings.TrimSpace(r.PathValue("credential_id"))
	if credID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_CREDENTIAL_ID", "credential_id is required")
		return
	}
	body, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	var req revokeCredentialDTO
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSONBytes(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
	}
	revoked, err := s.webauthn.RevokeCredential(r.Context(), sess.User.ID, credID, req.Reason)
	if err != nil {
		if errors.Is(err, auth.ErrCredentialNotFound) {
			writeError(w, http.StatusNotFound, "CREDENTIAL_NOT_FOUND", "passkey credential not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "CREDENTIAL_REVOCATION_FAILED", "failed to revoke credential")
		return
	}
	s.logger.Printf("webauthn credential revoked: user_id=%s credential_id=%s", sess.User.ID, revoked.ID)
	writeJSON(w, http.StatusOK, revoked)
}
