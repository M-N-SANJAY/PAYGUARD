package worker

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ContractVersion matches crates/payguard-cli/src/worker.rs.
const ContractVersion = "payguard.worker.v1"

// ErrWorkerUnavailable indicates the persistent Rust worker crashed, timed out, or closed.
// Callers must fail closed and never silently restart the worker or dispatch payments.
var ErrWorkerUnavailable = errors.New("rust authorization worker unavailable")

// Config configures the persistent Rust authorization worker child process.
type Config struct {
	WorkerBin       string
	WorkspaceRoot   string
	ProviderMode    string
	PythonBin       string
	EnvOverrides    []string
	CallTimeout     time.Duration
	ShutdownTimeout time.Duration
	Stderr          io.Writer
}

// LineItem matches payguard_core::domain::LineItem.
type LineItem struct {
	ItemID         string `json:"item_id"`
	Title          string `json:"title"`
	Quantity       uint32 `json:"quantity"`
	UnitPricePaise uint64 `json:"unit_price_paise"`
}

// FeeEntry matches payguard_core::money::FeeEntry.
type FeeEntry struct {
	Label            string `json:"label"`
	AmountPaise      uint64 `json:"amount_paise"`
	DisclosedUpfront bool   `json:"disclosed_upfront"`
}

// PriceBreakdown matches payguard_core::money::PriceBreakdown.
type PriceBreakdown struct {
	ItemsSubtotalPaise uint64     `json:"items_subtotal_paise"`
	TaxPaise           uint64     `json:"tax_paise"`
	ShippingPaise      uint64     `json:"shipping_paise"`
	Fees               []FeeEntry `json:"fees"`
	DiscountPaise      uint64     `json:"discount_paise"`
	FinalPayablePaise  uint64     `json:"final_payable_paise"`
}

// RustAuthorizationRequest matches payguard_core::domain::AuthorizationRequest.
// evaluation_unix_ts is intentionally omitted so callers can never supply trusted time.
type RustAuthorizationRequest struct {
	TxID                   string          `json:"tx_id"`
	IdempotencyKey         string          `json:"idempotency_key"`
	ClaimedAgentID         string          `json:"claimed_agent_id"`
	MissionID              string          `json:"mission_id"`
	ExpectedMissionVersion uint64          `json:"expected_mission_version"`
	MerchantID             string          `json:"merchant_id"`
	CheckoutDomain         string          `json:"checkout_domain"`
	PayeeID                string          `json:"payee_id"`
	Currency               string          `json:"currency"`
	ExpectedTotalPaise     uint64          `json:"expected_total_paise"`
	LineItems              []LineItem      `json:"line_items"`
	PriceBreakdown         PriceBreakdown  `json:"price_breakdown"`
	CheckoutHash           string          `json:"checkout_hash"`
	ApprovalToken          *string         `json:"approval_token"`
	UntrustedAgentContext  *string         `json:"untrusted_agent_context"`
	AP2Bundle              json.RawMessage `json:"ap2_bundle"`
	SellerQuote            json.RawMessage `json:"seller_quote,omitempty"`
}

// HealthPayload matches WorkerHealthPayload in crates/payguard-cli/src/worker.rs.
type HealthPayload struct {
	Status                string `json:"status"`
	PID                   uint32 `json:"pid"`
	WorkerInstanceID      string `json:"worker_instance_id"`
	StartedAtUnixTS       int64  `json:"started_at_unix_ts"`
	RequestsProcessed     uint64 `json:"requests_processed"`
	ProviderCallsReceived uint32 `json:"provider_calls_received"`
}

// AgentRegisteredPayload matches AgentRegisteredPayload in worker.rs.
type AgentRegisteredPayload struct {
	AgentID string `json:"agent_id"`
}

// RustPermit matches payguard_core::domain::AuthorizationPermit.
// The HMAC tag is decoded internally and MUST NOT be exposed to agents by the gateway.
type RustPermit struct {
	PermitID              string  `json:"permit_id"`
	TxID                  string  `json:"tx_id"`
	MissionID             string  `json:"mission_id"`
	MissionVersion        uint64  `json:"mission_version,omitempty"`
	MissionDigestHex      string  `json:"mission_digest_hex,omitempty"`
	AgentID               string  `json:"agent_id"`
	MerchantID            string  `json:"merchant_id"`
	PayeeID               string  `json:"payee_id"`
	AuthorizedAmountPaise uint64  `json:"authorized_amount_paise"`
	Currency              string  `json:"currency"`
	CheckoutHash          string  `json:"checkout_hash"`
	SellerQuoteDigestHex  *string `json:"seller_quote_digest_hex,omitempty"`
	IssuedAtUnixTS        int64   `json:"issued_at_unix_ts"`
	ExpiresAtUnixTS       int64   `json:"expires_at_unix_ts"`
	SigningKeyID          string  `json:"signing_key_id,omitempty"`
	HMACTagHex            string  `json:"hmac_tag_hex"`
}

// RustAuthorizationResponse matches payguard_core::domain::AuthorizationResponse.
type RustAuthorizationResponse struct {
	TxID                 string      `json:"tx_id"`
	AuthenticatedAgentID *string     `json:"authenticated_agent_id"`
	ClaimedAgentID       string      `json:"claimed_agent_id"`
	MissionID            string      `json:"mission_id"`
	ExpectedAmountPaise  uint64      `json:"expected_amount_paise"`
	RequestedAmountPaise uint64      `json:"requested_amount_paise"`
	Currency             string      `json:"currency"`
	MerchantID           string      `json:"merchant_id"`
	CheckoutDomain       string      `json:"checkout_domain"`
	PayeeID              string      `json:"payee_id"`
	Decision             string      `json:"decision"`
	ReasonCodes          []string    `json:"reason_codes"`
	Permit               *RustPermit `json:"permit"`
	IsIdempotentReplay   bool        `json:"is_idempotent_replay"`
	AP2Verified          *bool       `json:"ap2_verified"`
}

// DispatchPayload matches DispatchResponsePayload in worker.rs.
type DispatchPayload struct {
	TxID                  string  `json:"tx_id"`
	Outcome               string  `json:"outcome"`
	SettlementStatus      string  `json:"settlement_status"`
	PermitID              *string `json:"permit_id,omitempty"`
	ProviderRef           *string `json:"provider_ref,omitempty"`
	ProviderCode          *string `json:"provider_code,omitempty"`
	ReasonCode            *string `json:"reason_code,omitempty"`
	RetryProhibited       *bool   `json:"retry_prohibited,omitempty"`
	PermitState           *string `json:"permit_state,omitempty"`
	ProviderCallsReceived uint32  `json:"provider_calls_received"`
}

// MissionInspectPayload matches MissionInspectPayload in worker.rs.
type MissionInspectPayload struct {
	MissionID                string `json:"mission_id"`
	AgentID                  string `json:"agent_id"`
	Status                   string `json:"status"`
	Version                  uint64 `json:"version"`
	Currency                 string `json:"currency"`
	MaxItemPricePaise        uint64 `json:"max_item_price_paise"`
	MaxTotalExpenditurePaise uint64 `json:"max_total_expenditure_paise"`
	MaxQuantityPerTx         uint32 `json:"max_quantity_per_tx"`
	MaxCumulativeQuantity    uint32 `json:"max_cumulative_quantity"`
	ValidFromUnixTS          int64  `json:"valid_from_unix_ts"`
	ValidUntilUnixTS         int64  `json:"valid_until_unix_ts"`
	PreviouslySpentPaise     uint64 `json:"previously_spent_paise"`
	CurrentlyReservedPaise   uint64 `json:"currently_reserved_paise"`
	SpentQuantity            uint32 `json:"spent_quantity"`
	ReservedQuantity         uint32 `json:"reserved_quantity"`
}

// Response is the NDJSON envelope returned by `payguard worker`.
type Response struct {
	ContractVersion    string                     `json:"contract_version"`
	RequestID          string                     `json:"request_id"`
	OK                 bool                       `json:"ok"`
	ErrorCode          *string                    `json:"error_code,omitempty"`
	ErrorMessage       *string                    `json:"error_message,omitempty"`
	Health             *HealthPayload             `json:"health,omitempty"`
	AgentRegistered    *AgentRegisteredPayload    `json:"agent_registered,omitempty"`
	Authorization      *RustAuthorizationResponse `json:"authorization,omitempty"`
	Dispatch           *DispatchPayload           `json:"dispatch,omitempty"`
	Mission            *MissionInspectPayload     `json:"mission,omitempty"`
	Authoritative      *AuthoritativeEvalOutput   `json:"authoritative,omitempty"`
	PermitVerification *PermitVerificationPayload `json:"permit_verification,omitempty"`
}

// AuthoritativeMissionPayload matches Rust's AuthoritativeMissionSnapshot.
type AuthoritativeMissionPayload struct {
	Mission            RustMission `json:"mission"`
	CanonicalDigestHex string      `json:"canonical_digest_hex"`
	Approved           bool        `json:"approved"`
	SpentPaise         uint64      `json:"spent_paise"`
	HeldPaise          uint64      `json:"held_paise"`
	QtyBought          uint32      `json:"qty_bought"`
	QtyHeld            uint32      `json:"qty_held"`
}

// RustVelocityPolicy matches payguard_core::domain::VelocityPolicy.
type RustVelocityPolicy struct {
	WindowSecs           int64  `json:"window_secs"`
	AskUserAfterRequests uint64 `json:"ask_user_after_requests"`
	BlockAfterRequests   uint64 `json:"block_after_requests"`
}

// RustMission matches payguard_core::domain::Mission.
type RustMission struct {
	MissionID                string             `json:"mission_id"`
	AgentID                  string             `json:"agent_id"`
	Purpose                  string             `json:"purpose"`
	Currency                 string             `json:"currency"`
	MaxItemPricePaise        uint64             `json:"max_item_price_paise"`
	MaxTotalExpenditurePaise uint64             `json:"max_total_expenditure_paise"`
	MaxQuantityPerTx         uint32             `json:"max_quantity_per_tx"`
	MaxCumulativeQuantity    uint32             `json:"max_cumulative_quantity"`
	Status                   string             `json:"status"`
	Version                  uint64             `json:"version"`
	VerifiedMerchantsOnly    bool               `json:"verified_merchants_only"`
	FirstTimeMerchantReqAppr bool               `json:"first_time_merchant_requires_approval"`
	MaxPriceDriftBps         uint32             `json:"max_price_drift_bps"`
	FeePolicy                string             `json:"fee_policy"`
	VelocityPolicy           RustVelocityPolicy `json:"velocity_policy"`
	ValidFromUnixTS          int64              `json:"valid_from_unix_ts"`
	ValidUntilUnixTS         int64              `json:"valid_until_unix_ts"`
	PermitTTLSecs            int64              `json:"permit_ttl_secs"`
	RequireAP2Evidence       bool               `json:"require_ap2_evidence"`
	RequireSellerQuote       bool               `json:"require_seller_quote"`
}

// RustMerchantRecord matches payguard_core::merchant::MerchantRecord.
type RustMerchantRecord struct {
	MerchantID         string          `json:"merchant_id"`
	DisplayName        string          `json:"display_name"`
	CanonicalDomain    string          `json:"canonical_domain"`
	AllowedSubdomains  []string        `json:"allowed_subdomains"`
	RegisteredPayeeID  string          `json:"registered_payee_id"`
	VerificationStatus string          `json:"verification_status"`
	PublicJWK          json.RawMessage `json:"public_jwk"`
}

// RustMerchantKeyRecord matches payguard_core::quote::MerchantKeyRecord.
type RustMerchantKeyRecord struct {
	KeyID           string `json:"key_id"`
	KeyVersion      uint32 `json:"key_version"`
	PublicKeyBytes  []int  `json:"public_key_bytes"`
	Status          string `json:"status"`
	ExpiresAtUnixTS *int64 `json:"expires_at_unix_ts,omitempty"`
}

// AuthoritativeMerchantPayload matches Rust's AuthoritativeMerchantSnapshot.
type AuthoritativeMerchantPayload struct {
	Merchant       RustMerchantRecord      `json:"merchant"`
	Keys           []RustMerchantKeyRecord `json:"keys"`
	PreviouslyPaid bool                    `json:"previously_paid"`
	StatusActive   bool                    `json:"status_active"`
}

// AuthoritativeApprovalPayload matches Rust's AuthoritativeApprovalSnapshot.
type AuthoritativeApprovalPayload struct {
	ApprovalID       string `json:"approval_id"`
	MissionID        string `json:"mission_id"`
	MissionVersion   uint64 `json:"mission_version"`
	MissionDigestHex string `json:"mission_digest_hex"`
	TxID             string `json:"tx_id"`
	CheckoutHash     string `json:"checkout_hash"`
	MerchantID       string `json:"merchant_id"`
	PayeeID          string `json:"payee_id"`
	AmountPaise      uint64 `json:"amount_paise"`
	Currency         string `json:"currency"`
	SigningKeyID     string `json:"signing_key_id"`
	HMACTagHex       string `json:"hmac_tag_hex"`
	IssuedAtUnixTS   int64  `json:"issued_at_unix_ts"`
	ExpiresAtUnixTS  int64  `json:"expires_at_unix_ts"`
	Consumed         bool   `json:"consumed"`
	Voided           bool   `json:"voided"`
}

// ExternalRiskEvidence matches payguard_core::risk::ExternalRiskEvidence.
type ExternalRiskEvidence struct {
	PolicyVersion      string  `json:"policy_version"`
	TxID               string  `json:"tx_id"`
	MissionID          string  `json:"mission_id"`
	MerchantID         string  `json:"merchant_id"`
	PayeeID            string  `json:"payee_id"`
	AmountPaise        uint64  `json:"amount_paise"`
	Currency           string  `json:"currency"`
	Verdict            string  `json:"verdict"`
	TazamaEvaluationID *string `json:"tazama_evaluation_id,omitempty"`
	TazamaMsgID        *string `json:"tazama_msg_id,omitempty"`
	EndToEndID         *string `json:"end_to_end_id,omitempty"`
	EvaluatedAtUnixTS  int64   `json:"evaluated_at_unix_ts"`
	MaxAgeSecs         int64   `json:"max_age_secs,omitempty"`
	Detail             *string `json:"detail,omitempty"`
}

// AuthoritativeEvalInput matches Rust's AuthoritativeEvalInput.
type AuthoritativeEvalInput struct {
	AuthenticatedAgentID    string                        `json:"authenticated_agent_id"`
	AgentAP2PublicJWK       json.RawMessage               `json:"agent_ap2_public_jwk,omitempty"`
	Mission                 *AuthoritativeMissionPayload  `json:"mission"`
	Merchant                *AuthoritativeMerchantPayload `json:"merchant"`
	Approval                *AuthoritativeApprovalPayload `json:"approval"`
	RecentAttemptTimestamps []int64                       `json:"recent_attempt_timestamps"`
	AP2LeafAlreadyConsumed  bool                          `json:"ap2_leaf_already_consumed"`
	ExternalRisk            *ExternalRiskEvidence         `json:"external_risk,omitempty"`
	RequireExternalRisk     bool                          `json:"require_external_risk,omitempty"`
	Request                 RustAuthorizationRequest      `json:"request"`
}

// AuthoritativeEvalOutput matches Rust's AuthoritativeEvalOutput.
type AuthoritativeEvalOutput struct {
	Response                 RustAuthorizationResponse `json:"response"`
	RequestFingerprintHex    string                    `json:"request_fingerprint_hex"`
	TxQuantity               uint32                    `json:"tx_quantity"`
	AP2ClosedLeafHash        *string                   `json:"ap2_closed_leaf_hash,omitempty"`
	SellerQuoteID            *string                   `json:"seller_quote_id,omitempty"`
	SellerQuoteDigestHex     *string                   `json:"seller_quote_digest_hex,omitempty"`
	ApprovalConsumed         bool                      `json:"approval_consumed"`
	PermitCanonicalDigestHex *string                   `json:"permit_canonical_digest_hex,omitempty"`
	PermitHMACTagHex         *string                   `json:"permit_hmac_tag_hex,omitempty"`
	PermitSigningKeyID       *string                   `json:"permit_signing_key_id,omitempty"`
	EvidenceSnapshot         json.RawMessage           `json:"evidence_snapshot,omitempty"`
}

// PermitVerificationPayload matches Rust's PermitVerificationPayload.
type PermitVerificationPayload struct {
	Valid      bool    `json:"valid"`
	ReasonCode *string `json:"reason_code,omitempty"`
}

type evaluateAuthoritativeReq struct {
	ContractVersion string                 `json:"contract_version"`
	RequestID       string                 `json:"request_id"`
	Op              string                 `json:"op"`
	Input           AuthoritativeEvalInput `json:"input"`
}

type verifyPermitReq struct {
	ContractVersion       string     `json:"contract_version"`
	RequestID             string     `json:"request_id"`
	Op                    string     `json:"op"`
	Permit                RustPermit `json:"permit"`
	MissionStatus         string     `json:"mission_status"`
	MissionCurrentVersion uint64     `json:"mission_current_version"`
	MissionDigestHex      string     `json:"mission_digest_hex"`
	MissionApproved       bool       `json:"mission_approved"`
	MissionValidFrom      int64      `json:"mission_valid_from"`
	MissionValidUntil     int64      `json:"mission_valid_until"`
}

type healthReq struct {
	ContractVersion string `json:"contract_version"`
	RequestID       string `json:"request_id"`
	Op              string `json:"op"`
}

type registerAgentReq struct {
	ContractVersion string          `json:"contract_version"`
	RequestID       string          `json:"request_id"`
	Op              string          `json:"op"`
	AgentID         string          `json:"agent_id"`
	SecretToken     string          `json:"secret_token"`
	AP2PublicJWK    json.RawMessage `json:"ap2_public_jwk,omitempty"`
}

type authorizeReq struct {
	ContractVersion   string                   `json:"contract_version"`
	RequestID         string                   `json:"request_id"`
	Op                string                   `json:"op"`
	PresentingAgentID string                   `json:"presenting_agent_id"`
	SecretToken       string                   `json:"secret_token"`
	Request           RustAuthorizationRequest `json:"request"`
}

type dispatchReq struct {
	ContractVersion   string `json:"contract_version"`
	RequestID         string `json:"request_id"`
	Op                string `json:"op"`
	PresentingAgentID string `json:"presenting_agent_id"`
	SecretToken       string `json:"secret_token"`
	TxID              string `json:"tx_id"`
}

type inspectMissionReq struct {
	ContractVersion string `json:"contract_version"`
	RequestID       string `json:"request_id"`
	Op              string `json:"op"`
	MissionID       string `json:"mission_id"`
}

type scanResult struct {
	ok   bool
	line string
	err  error
}

// Client owns a single persistent `payguard worker` child process over stdin/stdout NDJSON.
// On transport failure or protocol corruption it marks itself failed and fails closed without
// silently restarting the worker (which would wipe in-memory budgets and replay registries).
type Client struct {
	mu              sync.Mutex
	cmd             *exec.Cmd
	guard           *processGuard
	stdin           io.WriteCloser
	scanner         *bufio.Scanner
	waitDone        chan struct{}
	callTimeout     time.Duration
	shutdownTimeout time.Duration
	workerPID       int
	closed          bool
	failed          bool
	seq             atomic.Uint64
}

// Start spawns the persistent Rust authorization worker child process and attaches an
// OS-native lifecycle guard (Windows Job Object / Linux Pdeathsig / Unix process group).
func Start(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.WorkerBin) == "" {
		return nil, errors.New("worker binary path must be non-empty")
	}
	providerMode := strings.TrimSpace(cfg.ProviderMode)
	if providerMode == "" {
		providerMode = "approve"
	}
	args := []string{"worker", "--provider-mode", providerMode}
	if strings.TrimSpace(cfg.WorkspaceRoot) != "" {
		args = append(args, "--workspace-root", cfg.WorkspaceRoot)
	}

	cmd := exec.Command(cfg.WorkerBin, args...)
	if cfg.Stderr != nil {
		cmd.Stderr = cfg.Stderr
	} else {
		cmd.Stderr = os.Stderr
	}
	if len(cfg.EnvOverrides) > 0 || strings.TrimSpace(cfg.PythonBin) != "" {
		overrides := make(map[string]string, len(cfg.EnvOverrides)+1)
		overrideOrder := make([]string, 0, len(cfg.EnvOverrides)+1)
		for _, kv := range cfg.EnvOverrides {
			eq := strings.IndexByte(kv, '=')
			if eq <= 0 {
				continue
			}
			keyUpper := strings.ToUpper(kv[:eq])
			if _, exists := overrides[keyUpper]; !exists {
				overrideOrder = append(overrideOrder, keyUpper)
			}
			overrides[keyUpper] = kv
		}
		if pythonBin := strings.TrimSpace(cfg.PythonBin); pythonBin != "" {
			keyUpper := "PAYGUARD_PYTHON_BIN"
			if _, exists := overrides[keyUpper]; !exists {
				overrideOrder = append(overrideOrder, keyUpper)
			}
			overrides[keyUpper] = "PAYGUARD_PYTHON_BIN=" + pythonBin
		}

		baseEnv := os.Environ()
		env := make([]string, 0, len(baseEnv)+len(overrides))
		for _, kv := range baseEnv {
			eq := strings.IndexByte(kv, '=')
			if eq > 0 {
				if _, replaced := overrides[strings.ToUpper(kv[:eq])]; replaced {
					continue
				}
			}
			env = append(env, kv)
		}
		for _, keyUpper := range overrideOrder {
			env = append(env, overrides[keyUpper])
		}
		cmd.Env = env
	}

	return startCommand(cmd, cfg.CallTimeout, cfg.ShutdownTimeout)
}

func startCommand(cmd *exec.Cmd, callTimeout, shutdownTimeout time.Duration) (*Client, error) {
	configureProcess(cmd)

	guard, err := prepareProcessGuard()
	if err != nil {
		return nil, fmt.Errorf("prepare process lifecycle guard: %w", err)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		guard.close()
		return nil, fmt.Errorf("worker stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		guard.close()
		return nil, fmt.Errorf("worker stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		guard.close()
		return nil, fmt.Errorf("start rust worker: %w", err)
	}

	if err := guard.attach(cmd); err != nil {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		guard.close()
		return nil, fmt.Errorf("attach process lifecycle guard: %w", err)
	}

	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		_ = cmd.Wait()
	}()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	if callTimeout <= 0 {
		callTimeout = 30 * time.Second
	}
	if shutdownTimeout <= 0 {
		shutdownTimeout = 3 * time.Second
	}

	return &Client{
		cmd:             cmd,
		guard:           guard,
		stdin:           stdin,
		scanner:         scanner,
		waitDone:        waitDone,
		callTimeout:     callTimeout,
		shutdownTimeout: shutdownTimeout,
		workerPID:       cmd.Process.Pid,
	}, nil
}

// WorkerPID returns the OS process ID of the single persistent worker spawned at Start.
func (c *Client) WorkerPID() int {
	return c.workerPID
}

// WaitDone returns a channel closed once the underlying worker process has exited.
func (c *Client) WaitDone() <-chan struct{} {
	return c.waitDone
}

func (c *Client) nextRequestID(prefix string) string {
	n := c.seq.Add(1)
	return fmt.Sprintf("%s-%d", prefix, n)
}

func (c *Client) failLocked() {
	c.failed = true
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.guard != nil {
		c.guard.terminateTree(c.cmd)
	} else if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	if c.waitDone != nil {
		select {
		case <-c.waitDone:
		case <-time.After(c.shutdownTimeout):
		}
	}
	if c.guard != nil {
		c.guard.close()
		c.guard = nil
	}
}

func (c *Client) call(reqID string, payload any) (*Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed || c.failed {
		return nil, ErrWorkerUnavailable
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal worker request: %w", err)
	}
	raw = append(raw, '\n')
	if _, err := c.stdin.Write(raw); err != nil {
		c.failLocked()
		return nil, fmt.Errorf("%w: write failed: %v", ErrWorkerUnavailable, err)
	}

	resCh := make(chan scanResult, 1)
	go func(s *bufio.Scanner) {
		ok := s.Scan()
		if !ok {
			resCh <- scanResult{ok: false, err: s.Err()}
			return
		}
		resCh <- scanResult{ok: true, line: s.Text()}
	}(c.scanner)

	var sr scanResult
	select {
	case sr = <-resCh:
	case <-time.After(c.callTimeout):
		c.failLocked()
		return nil, fmt.Errorf("%w: call timed out after %s", ErrWorkerUnavailable, c.callTimeout)
	}

	if !sr.ok {
		c.failLocked()
		if sr.err != nil {
			return nil, fmt.Errorf("%w: read failed: %v", ErrWorkerUnavailable, sr.err)
		}
		return nil, fmt.Errorf("%w: unexpected EOF", ErrWorkerUnavailable)
	}

	var resp Response
	if err := json.Unmarshal([]byte(sr.line), &resp); err != nil {
		c.failLocked()
		return nil, fmt.Errorf("%w: invalid response JSON: %v", ErrWorkerUnavailable, err)
	}
	if resp.ContractVersion != ContractVersion {
		c.failLocked()
		return nil, fmt.Errorf("%w: mismatched contract version '%s'", ErrWorkerUnavailable, resp.ContractVersion)
	}
	if resp.RequestID != reqID {
		c.failLocked()
		return nil, fmt.Errorf("%w: mismatched request_id (want '%s', got '%s')", ErrWorkerUnavailable, reqID, resp.RequestID)
	}
	return &resp, nil
}

// Health queries worker liveness and persistent engine counters.
func (c *Client) Health() (*HealthPayload, error) {
	id := c.nextRequestID("health")
	resp, err := c.call(id, healthReq{
		ContractVersion: ContractVersion,
		RequestID:       id,
		Op:              "health",
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Health == nil {
		return nil, fmt.Errorf("worker health error: %v", resp.ErrorMessage)
	}
	return resp.Health, nil
}

// RegisterAgent registers an agent and its generated credential inside the persistent Rust worker.
func (c *Client) RegisterAgent(agentID, secretToken string, ap2PublicJWK json.RawMessage) (*AgentRegisteredPayload, error) {
	id := c.nextRequestID("reg")
	resp, err := c.call(id, registerAgentReq{
		ContractVersion: ContractVersion,
		RequestID:       id,
		Op:              "register_agent",
		AgentID:         agentID,
		SecretToken:     secretToken,
		AP2PublicJWK:    ap2PublicJWK,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.AgentRegistered == nil {
		msg := "registration failed"
		if resp.ErrorMessage != nil {
			msg = *resp.ErrorMessage
		}
		return nil, errors.New(msg)
	}
	return resp.AgentRegistered, nil
}

// Authorize forwards a payment authorization request to Rust with the agent's real credential.
func (c *Client) Authorize(presentingAgentID, secretToken string, req RustAuthorizationRequest) (*RustAuthorizationResponse, error) {
	if req.LineItems == nil {
		req.LineItems = []LineItem{}
	}
	if req.PriceBreakdown.Fees == nil {
		req.PriceBreakdown.Fees = []FeeEntry{}
	}
	if len(req.AP2Bundle) == 0 {
		req.AP2Bundle = json.RawMessage("null")
	}

	id := c.nextRequestID("auth")
	resp, err := c.call(id, authorizeReq{
		ContractVersion:   ContractVersion,
		RequestID:         id,
		Op:                "authorize",
		PresentingAgentID: presentingAgentID,
		SecretToken:       secretToken,
		Request:           req,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Authorization == nil {
		msg := "authorization call failed"
		if resp.ErrorMessage != nil {
			msg = *resp.ErrorMessage
		}
		return nil, errors.New(msg)
	}
	return resp.Authorization, nil
}

// Dispatch invokes the Rust worker's lifecycle guard and simulated provider for an authorized tx_id.
func (c *Client) Dispatch(presentingAgentID, secretToken, txID string) (*DispatchPayload, error) {
	id := c.nextRequestID("disp")
	resp, err := c.call(id, dispatchReq{
		ContractVersion:   ContractVersion,
		RequestID:         id,
		Op:                "dispatch",
		PresentingAgentID: presentingAgentID,
		SecretToken:       secretToken,
		TxID:              txID,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Dispatch == nil {
		msg := "dispatch call failed"
		if resp.ErrorMessage != nil {
			msg = *resp.ErrorMessage
		}
		return nil, errors.New(msg)
	}
	return resp.Dispatch, nil
}

// InspectMission reads Mission limits and current spend/reservation ledger state from Rust.
func (c *Client) InspectMission(missionID string) (*MissionInspectPayload, error) {
	id := c.nextRequestID("mission")
	resp, err := c.call(id, inspectMissionReq{
		ContractVersion: ContractVersion,
		RequestID:       id,
		Op:              "inspect_mission",
		MissionID:       missionID,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Mission == nil {
		msg := "inspect mission failed"
		if resp.ErrorMessage != nil {
			msg = *resp.ErrorMessage
		}
		return nil, errors.New(msg)
	}
	return resp.Mission, nil
}

// EvaluateAuthoritative invokes stateless Rust evaluation against an authoritative PostgreSQL snapshot.
func (c *Client) EvaluateAuthoritative(input AuthoritativeEvalInput) (*AuthoritativeEvalOutput, error) {
	if input.Request.LineItems == nil {
		input.Request.LineItems = []LineItem{}
	}
	if input.Request.PriceBreakdown.Fees == nil {
		input.Request.PriceBreakdown.Fees = []FeeEntry{}
	}
	if len(input.Request.AP2Bundle) == 0 {
		input.Request.AP2Bundle = json.RawMessage("null")
	}
	if input.RecentAttemptTimestamps == nil {
		input.RecentAttemptTimestamps = []int64{}
	}
	id := c.nextRequestID("authz")
	resp, err := c.call(id, evaluateAuthoritativeReq{
		ContractVersion: ContractVersion,
		RequestID:       id,
		Op:              "evaluate_authoritative",
		Input:           input,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Authoritative == nil {
		msg := "authoritative evaluation failed"
		if resp.ErrorMessage != nil {
			msg = *resp.ErrorMessage
		}
		return nil, errors.New(msg)
	}
	return resp.Authoritative, nil
}

// VerifyPermit asks Rust to verify permit HMAC, expiry, and exact Mission version/digest bindings.
func (c *Client) VerifyPermit(permit RustPermit, missionStatus string, missionVersion uint64, missionDigestHex string, missionApproved bool, validFrom, validUntil int64) (*PermitVerificationPayload, error) {
	id := c.nextRequestID("vpmt")
	resp, err := c.call(id, verifyPermitReq{
		ContractVersion:       ContractVersion,
		RequestID:             id,
		Op:                    "verify_permit",
		Permit:                permit,
		MissionStatus:         missionStatus,
		MissionCurrentVersion: missionVersion,
		MissionDigestHex:      missionDigestHex,
		MissionApproved:       missionApproved,
		MissionValidFrom:      validFrom,
		MissionValidUntil:     validUntil,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.PermitVerification == nil {
		msg := "permit verification failed"
		if resp.ErrorMessage != nil {
			msg = *resp.ErrorMessage
		}
		return nil, errors.New(msg)
	}
	return resp.PermitVerification, nil
}

// Close gracefully shuts down the worker by closing stdin, waiting up to shutdownTimeout,
// and escalating to OS process-tree termination if it does not exit in time.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.waitDone != nil {
		select {
		case <-c.waitDone:
		case <-time.After(c.shutdownTimeout):
			if c.guard != nil {
				c.guard.terminateTree(c.cmd)
			} else if c.cmd != nil && c.cmd.Process != nil {
				_ = c.cmd.Process.Kill()
			}
			select {
			case <-c.waitDone:
			case <-time.After(2 * time.Second):
			}
		}
	}
	if c.guard != nil {
		c.guard.close()
		c.guard = nil
	}
	return nil
}

// KillForTest forcefully terminates the underlying worker process to simulate failure.
func (c *Client) KillForTest() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failLocked()
}
