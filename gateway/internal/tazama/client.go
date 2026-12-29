package tazama

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
)

// Config configures the Tazama v4.0.0 client adapter.
type Config struct {
	Enabled             bool
	TMSBaseURL          string
	NATSURL             string
	AdjudicationSubject string
	InterdictionSubject string
	TenantID            string
	HTTPTimeout         time.Duration
	EvalTimeout         time.Duration
	MaxHTTPRetries      int
	MaxResultAge        time.Duration
	MaxInFlight         int
	BreakerThreshold    int
	BreakerResetTimeout time.Duration
	ReplayChecker       func(ctx context.Context, evalID string) (bool, error)
}

func ConfigFromEnv() Config {
	envBool := func(k string, def bool) bool {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		switch v {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		default:
			return def
		}
	}
	envDur := func(k string, def time.Duration) time.Duration {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				return d
			}
		}
		return def
	}
	envInt := func(k string, def int) int {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				return n
			}
		}
		return def
	}
	envStr := func(k, def string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return def
	}

	return Config{
		Enabled:             envBool("PAYGUARD_TAZAMA_ENABLED", false),
		TMSBaseURL:          strings.TrimRight(envStr("PAYGUARD_TAZAMA_TMS_URL", "http://127.0.0.1:5000"), "/"),
		NATSURL:             envStr("PAYGUARD_TAZAMA_NATS_URL", "nats://127.0.0.1:4222"),
		AdjudicationSubject: envStr("PAYGUARD_TAZAMA_ADJUDICATION_SUBJECT", DefaultAdjudicationSubject),
		InterdictionSubject: envStr("PAYGUARD_TAZAMA_INTERDICTION_SUBJECT", DefaultInterdictionSubject),
		TenantID:            envStr("PAYGUARD_TAZAMA_TENANT_ID", DefaultTenantID),
		HTTPTimeout:         envDur("PAYGUARD_TAZAMA_HTTP_TIMEOUT", 2*time.Second),
		EvalTimeout:         envDur("PAYGUARD_TAZAMA_EVAL_TIMEOUT", 4*time.Second),
		MaxHTTPRetries:      envInt("PAYGUARD_TAZAMA_HTTP_RETRIES", 1),
		MaxResultAge:        envDur("PAYGUARD_TAZAMA_MAX_RESULT_AGE", 30*time.Second),
		MaxInFlight:         envInt("PAYGUARD_TAZAMA_MAX_INFLIGHT", 256),
		BreakerThreshold:    envInt("PAYGUARD_TAZAMA_BREAKER_THRESHOLD", 3),
		BreakerResetTimeout: envDur("PAYGUARD_TAZAMA_BREAKER_RESET", 10*time.Second),
	}
}

// RiskEvalRequest carries ONLY verified PAYGUARD data for Tazama screening.
type RiskEvalRequest struct {
	TxID        string
	MissionID   string
	UserID      string
	AgentID     string
	MerchantID  string
	PayeeID     string
	AmountPaise uint64
	Currency    string
	ServerTime  time.Time
}

// RiskEvalResult is the complete outcome returned by an Evaluator.
type RiskEvalResult struct {
	PolicyVersion         string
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
	EvidenceJSON          json.RawMessage
	LatencyMs             int64
	EvaluatedAt           time.Time
}

// FeedbackRequest reports an actual payment lifecycle transition back to Tazama as pacs.002.001.12.
type FeedbackRequest struct {
	TxID         string
	PaymentStage string // PROVIDER_AUTHORIZED, CAPTURED, DECLINED, UNKNOWN, SETTLED
	EndToEndID   string
	Currency     string
	ServerTime   time.Time
}

// FeedbackResult reports the outcome of sending a pacs.002.001.12 feedback event.
type FeedbackResult struct {
	IsoTxSts    string
	TazamaMsgID string
	EndToEndID  string
	Delivered   bool
	Error       error
}

// HealthStatus reports Tazama integration health and diagnostics.
type HealthStatus struct {
	Enabled         bool         `json:"enabled"`
	Status          string       `json:"status"` // ok | degraded | unavailable | disabled
	TMSReachable    bool         `json:"tms_reachable"`
	NATSConnected   bool         `json:"nats_connected"`
	CircuitState    CircuitState `json:"circuit_state"`
	Evaluations     uint64       `json:"evaluations"`
	ClearCount      uint64       `json:"clear_count"`
	AskUserCount    uint64       `json:"ask_user_count"`
	BlockCount      uint64       `json:"block_count"`
	FailureCount    uint64       `json:"failure_count"`
	DelayedDropped  uint64       `json:"delayed_dropped"`
	FeedbackSent    uint64       `json:"feedback_sent"`
	FeedbackFailed  uint64       `json:"feedback_failed"`
	LastError       string       `json:"last_error,omitempty"`
	PolicyVersion   string       `json:"policy_version"`
	ContractVersion string       `json:"contract_version"`
}

// Evaluator defines the gateway's external risk-evaluation boundary.
type Evaluator interface {
	Evaluate(ctx context.Context, req RiskEvalRequest) RiskEvalResult
	SendPostPaymentFeedback(ctx context.Context, req FeedbackRequest) FeedbackResult
	Health(ctx context.Context) HealthStatus
	Close() error
}

// MapPaymentStageToISOTxSts maps PAYGUARD lifecycle stages to ISO 20022 TxSts codes.
// Authorization is NEVER reported as settlement ("ACCC").
func MapPaymentStageToISOTxSts(stage string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(stage)) {
	case "PROVIDER_AUTHORIZED":
		return TxStsAuthorized, nil
	case "CAPTURED", "SETTLED":
		return TxStsCaptured, nil
	case "DECLINED", "FAILED":
		return TxStsDeclined, nil
	case "UNKNOWN":
		return TxStsPending, nil
	default:
		return "", fmt.Errorf("unsupported payment stage %q for Tazama feedback", stage)
	}
}

type waiter struct {
	msgID      string
	instrID    string
	endToEndID string
	ch         chan []byte
}

type cachedEval struct {
	res       RiskEvalResult
	expiresAt time.Time
}

// Client integrates PAYGUARD with pinned official Tazama v4.0.0 over HTTP (TMS) + NATS (CMSRequest).
type Client struct {
	cfg        Config
	httpClient *http.Client
	breaker    *CircuitBreaker
	nowFn      func() time.Time

	ncMu    sync.RWMutex
	nc      *nats.Conn
	adjSub  *nats.Subscription
	intSub  *nats.Subscription
	closed  bool
	lastErr atomic.Value

	waitMu  sync.Mutex
	waiters map[string]*waiter // keyed by msgID

	seenMu  sync.Mutex
	seenIDs map[string]time.Time

	cacheMu sync.Mutex
	inFl    map[string]*inFlightEval
	recent  map[string]cachedEval

	evalCount      atomic.Uint64
	clearCount     atomic.Uint64
	askCount       atomic.Uint64
	blockCount     atomic.Uint64
	failCount      atomic.Uint64
	delayedDropped atomic.Uint64
	feedbackSent   atomic.Uint64
	feedbackFailed atomic.Uint64
}

type inFlightEval struct {
	done chan struct{}
	res  RiskEvalResult
}

func NewClient(cfg Config) (*Client, error) {
	if cfg.TMSBaseURL == "" {
		return nil, errors.New("tazama TMSBaseURL must be non-empty")
	}
	if cfg.AdjudicationSubject == "" {
		cfg.AdjudicationSubject = DefaultAdjudicationSubject
	}
	if cfg.InterdictionSubject == "" {
		cfg.InterdictionSubject = DefaultInterdictionSubject
	}
	if cfg.TenantID == "" {
		cfg.TenantID = DefaultTenantID
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 2 * time.Second
	}
	if cfg.EvalTimeout <= 0 {
		cfg.EvalTimeout = 4 * time.Second
	}
	if cfg.MaxResultAge <= 0 {
		cfg.MaxResultAge = 30 * time.Second
	}
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = 256
	}
	c := &Client{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: cfg.HTTPTimeout},
		breaker:    NewCircuitBreaker(cfg.BreakerThreshold, cfg.BreakerResetTimeout),
		nowFn:      func() time.Time { return time.Now().UTC() },
		waiters:    make(map[string]*waiter),
		seenIDs:    make(map[string]time.Time),
		inFl:       make(map[string]*inFlightEval),
		recent:     make(map[string]cachedEval),
	}
	// Best-effort connect so gateway starts cleanly even during Tazama outage (fails closed at eval time).
	_ = c.ensureNATSConnected()
	return c, nil
}

func (c *Client) SetReplayChecker(fn func(ctx context.Context, evalID string) (bool, error)) {
	c.cfg.ReplayChecker = fn
}

func (c *Client) ensureNATSConnected() error {
	c.ncMu.Lock()
	defer c.ncMu.Unlock()
	if c.closed {
		return errors.New("tazama client closed")
	}
	if c.nc != nil && c.nc.IsConnected() && c.adjSub != nil && c.adjSub.IsValid() {
		return nil
	}
	if c.nc != nil {
		c.nc.Close()
		c.nc = nil
		c.adjSub = nil
		c.intSub = nil
	}
	if strings.TrimSpace(c.cfg.NATSURL) == "" {
		return errors.New("tazama NATS URL not configured")
	}
	nc, err := nats.Connect(c.cfg.NATSURL,
		nats.Timeout(c.cfg.HTTPTimeout),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(200*time.Millisecond),
		nats.Name("payguard-tazama-adapter"),
	)
	if err != nil {
		c.lastErr.Store(err.Error())
		return err
	}
	adjSub, err := nc.Subscribe(c.cfg.AdjudicationSubject, func(msg *nats.Msg) {
		c.handleResultMessage(msg.Data)
	})
	if err != nil {
		nc.Close()
		c.lastErr.Store(err.Error())
		return err
	}
	intSub, _ := nc.Subscribe(c.cfg.InterdictionSubject, func(msg *nats.Msg) {
		c.handleResultMessage(msg.Data)
	})
	if err := nc.FlushTimeout(c.cfg.HTTPTimeout); err != nil {
		nc.Close()
		c.lastErr.Store(err.Error())
		return err
	}
	c.nc = nc
	c.adjSub = adjSub
	c.intSub = intSub
	return nil
}

func (c *Client) handleResultMessage(data []byte) {
	msgID := extractCorrelationMsgID(data)
	if msgID == "" {
		c.delayedDropped.Add(1)
		return
	}
	c.waitMu.Lock()
	w, ok := c.waiters[msgID]
	if ok {
		delete(c.waiters, msgID)
	}
	c.waitMu.Unlock()
	if !ok {
		c.delayedDropped.Add(1)
		return
	}
	select {
	case w.ch <- append([]byte(nil), data...):
	default:
		c.delayedDropped.Add(1)
	}
}

func extractCorrelationMsgID(raw []byte) string {
	var env struct {
		Transaction map[string]any `json:"transaction"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Transaction == nil {
		return ""
	}
	if p2, ok := env.Transaction["FIToFIPmtSts"].(map[string]any); ok {
		if hdr, ok := p2["GrpHdr"].(map[string]any); ok {
			return asStr(hdr["MsgId"])
		}
	}
	if p8, ok := env.Transaction["FIToFICstmrCdtTrf"].(map[string]any); ok {
		if hdr, ok := p8["GrpHdr"].(map[string]any); ok {
			return asStr(hdr["MsgId"])
		}
	}
	return ""
}

func (c *Client) DeterministicIDs(txID string) (msgID, endToEndID string) {
	sum := sha256.Sum256([]byte("payguard-tazama-v4:" + txID))
	short := hex.EncodeToString(sum[:10])
	return "PGMSG-" + short, "PGE2E-" + short
}

func (c *Client) Evaluate(ctx context.Context, req RiskEvalRequest) RiskEvalResult {
	start := c.nowFn()
	c.evalCount.Add(1)

	now := req.ServerTime.UTC()
	if now.IsZero() {
		now = start
	}
	msgID, endToEndID := c.DeterministicIDs(req.TxID)

	failResult := func(verdict, reasonCode, detail string) RiskEvalResult {
		c.failCount.Add(1)
		c.lastErr.Store(detail)
		return RiskEvalResult{
			PolicyVersion: PolicyVersion,
			Verdict:       verdict,
			TazamaMsgID:   msgID,
			EndToEndID:    endToEndID,
			TenantID:      c.cfg.TenantID,
			ReasonCodes:   []string{reasonCode},
			Detail:        detail,
			LatencyMs:     time.Since(start).Milliseconds(),
			EvaluatedAt:   c.nowFn(),
		}
	}

	// Idempotent deduplication for duplicate evaluations of the exact same tx_id.
	c.cacheMu.Lock()
	if cached, ok := c.recent[req.TxID]; ok && start.Before(cached.expiresAt) {
		c.cacheMu.Unlock()
		return cached.res
	}
	if inf, ok := c.inFl[req.TxID]; ok {
		c.cacheMu.Unlock()
		select {
		case <-inf.done:
			return inf.res
		case <-ctx.Done():
			return failResult(VerdictTimeout, "TAZAMA_TIMEOUT", "caller context cancelled waiting for in-flight evaluation")
		}
	}
	inf := &inFlightEval{done: make(chan struct{})}
	c.inFl[req.TxID] = inf
	c.cacheMu.Unlock()

	defer func() {
		c.cacheMu.Lock()
		delete(c.inFl, req.TxID)
		if inf.res.Verdict == VerdictClear || inf.res.Verdict == VerdictAskUser || inf.res.Verdict == VerdictBlock {
			c.recent[req.TxID] = cachedEval{res: inf.res, expiresAt: c.nowFn().Add(c.cfg.MaxResultAge)}
			// Keep recent map bounded.
			if len(c.recent) > 1024 {
				nowCut := c.nowFn()
				for k, v := range c.recent {
					if nowCut.After(v.expiresAt) {
						delete(c.recent, k)
					}
				}
			}
		}
		c.cacheMu.Unlock()
		close(inf.done)
	}()

	if !c.breaker.Allow(start) {
		inf.res = failResult(VerdictCircuitOpen, "TAZAMA_CIRCUIT_OPEN", "Tazama circuit breaker is open; failing closed")
		return inf.res
	}

	if err := c.ensureNATSConnected(); err != nil {
		c.breaker.RecordFailure(c.nowFn())
		inf.res = failResult(VerdictUnavailable, "TAZAMA_UNAVAILABLE", fmt.Sprintf("NATS unavailable: %v", err))
		return inf.res
	}

	// Register bounded waiter BEFORE submitting HTTP request so fast async replies are never missed.
	w := &waiter{
		msgID:      msgID,
		instrID:    req.TxID,
		endToEndID: endToEndID,
		ch:         make(chan []byte, 1),
	}
	c.waitMu.Lock()
	if len(c.waiters) >= c.cfg.MaxInFlight {
		c.waitMu.Unlock()
		c.breaker.RecordFailure(c.nowFn())
		inf.res = failResult(VerdictUnavailable, "TAZAMA_UNAVAILABLE", "Tazama in-flight waiter capacity reached")
		return inf.res
	}
	c.waiters[msgID] = w
	c.waitMu.Unlock()
	defer func() {
		c.waitMu.Lock()
		delete(c.waiters, msgID)
		c.waitMu.Unlock()
	}()

	// Step 1: Submit pacs.008.001.10 (populates Tazama DataCache & raw_history).
	// event_history.transaction enforces UNIQUE (msgId, tenantId), so pacs.008 must use a distinct MsgId from pacs.002.
	p8MsgID := "PGMSG8-" + strings.TrimPrefix(msgID, "PGMSG-")
	p8 := BuildPacs008(req, p8MsgID, endToEndID, now)
	p8Bytes, err := json.Marshal(p8)
	if err != nil {
		inf.res = failResult(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", fmt.Sprintf("marshal pacs.008: %v", err))
		return inf.res
	}
	if err := ValidatePacs008Schema(p8Bytes); err != nil {
		inf.res = failResult(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", fmt.Sprintf("pacs.008 schema error: %v", err))
		return inf.res
	}
	if err := c.postWithRetry(ctx, EndpointPacs008, p8Bytes); err != nil {
		c.breaker.RecordFailure(c.nowFn())
		inf.res = failResult(VerdictUnavailable, "TAZAMA_UNAVAILABLE", fmt.Sprintf("TMS pacs.008 submit failed: %v", err))
		return inf.res
	}

	// Step 2: Submit pre-auth pacs.002.001.12 with TxSts="ACCP" (never claiming settlement "ACCC").
	p2 := BuildPacs002(msgID, req.TxID, endToEndID, TxStsPreAuth, req.Currency, now)
	p2Bytes, err := json.Marshal(p2)
	if err != nil {
		inf.res = failResult(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", fmt.Sprintf("marshal pacs.002: %v", err))
		return inf.res
	}
	if err := ValidatePacs002Schema(p2Bytes); err != nil {
		inf.res = failResult(VerdictMalformed, "TAZAMA_MALFORMED_RESULT", fmt.Sprintf("pacs.002 schema error: %v", err))
		return inf.res
	}
	if err := c.postWithRetry(ctx, EndpointPacs002, p2Bytes); err != nil {
		c.breaker.RecordFailure(c.nowFn())
		inf.res = failResult(VerdictUnavailable, "TAZAMA_UNAVAILABLE", fmt.Sprintf("TMS pacs.002 submit failed: %v", err))
		return inf.res
	}

	// Step 3: Wait for correlated CMSRequest on NATS within bounded EvalTimeout.
	evalCtx, cancel := context.WithTimeout(ctx, c.cfg.EvalTimeout)
	defer cancel()

	var rawResult []byte
	select {
	case rawResult = <-w.ch:
	case <-evalCtx.Done():
		c.breaker.RecordFailure(c.nowFn())
		inf.res = failResult(VerdictTimeout, "TAZAMA_TIMEOUT", fmt.Sprintf("timed out waiting for Tazama adjudication after %s", c.cfg.EvalTimeout))
		return inf.res
	}

	mapped := ValidateAndMapCMSRequest(rawResult, msgID, req.TxID, endToEndID, c.cfg.TenantID, c.nowFn(), c.cfg.MaxResultAge)
	res := RiskEvalResult{
		PolicyVersion:         PolicyVersion,
		Verdict:               mapped.Verdict,
		TazamaEvaluationID:    mapped.TazamaEvaluationID,
		TazamaMsgID:           mapped.TazamaMsgID,
		EndToEndID:            mapped.EndToEndID,
		TenantID:              mapped.TenantID,
		TazamaStatus:          mapped.TazamaStatus,
		TypologyScore:         mapped.TypologyScore,
		AlertThreshold:        mapped.AlertThreshold,
		InterdictionThreshold: mapped.InterdictionThreshold,
		ReasonCodes:           mapped.ReasonCodes,
		Detail:                mapped.Detail,
		EvidenceDigestHex:     mapped.EvidenceDigestHex,
		EvidenceJSON:          json.RawMessage(rawResult),
		LatencyMs:             time.Since(start).Milliseconds(),
		EvaluatedAt:           mapped.EvaluatedAt,
	}

	// Anti-replay verification (in-memory bounded cache + optional durable PG lookup).
	if res.TazamaEvaluationID != "" {
		if c.isEvaluationIDSeen(res.TazamaEvaluationID) {
			res.Verdict = VerdictReplayed
			res.ReasonCodes = []string{"TAZAMA_REPLAYED_RESULT"}
			res.Detail = "duplicate Tazama evaluationID replayed"
			c.failCount.Add(1)
			inf.res = res
			return inf.res
		}
		if c.cfg.ReplayChecker != nil {
			if seen, err := c.cfg.ReplayChecker(ctx, res.TazamaEvaluationID); err != nil {
				res.Verdict = VerdictUnavailable
				res.ReasonCodes = []string{"TAZAMA_UNAVAILABLE"}
				res.Detail = fmt.Sprintf("replay check failed: %v", err)
				c.failCount.Add(1)
				inf.res = res
				return inf.res
			} else if seen {
				res.Verdict = VerdictReplayed
				res.ReasonCodes = []string{"TAZAMA_REPLAYED_RESULT"}
				res.Detail = "Tazama evaluationID already recorded in durable store"
				c.failCount.Add(1)
				inf.res = res
				return inf.res
			}
		}
		c.markEvaluationIDSeen(res.TazamaEvaluationID)
	}

	switch res.Verdict {
	case VerdictClear:
		c.breaker.RecordSuccess()
		c.clearCount.Add(1)
	case VerdictAskUser:
		c.breaker.RecordSuccess()
		c.askCount.Add(1)
	case VerdictBlock:
		c.breaker.RecordSuccess()
		c.blockCount.Add(1)
	default:
		// Malformed/correlation/stale results are untrusted service responses.
		c.breaker.RecordFailure(c.nowFn())
		c.failCount.Add(1)
	}

	inf.res = res
	return res
}

func (c *Client) isEvaluationIDSeen(id string) bool {
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	exp, ok := c.seenIDs[id]
	return ok && c.nowFn().Before(exp)
}

func (c *Client) markEvaluationIDSeen(id string) {
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	now := c.nowFn()
	if len(c.seenIDs) > 4096 {
		for k, exp := range c.seenIDs {
			if now.After(exp) {
				delete(c.seenIDs, k)
			}
		}
	}
	c.seenIDs[id] = now.Add(10 * time.Minute)
}

func (c *Client) postWithRetry(ctx context.Context, path string, body []byte) error {
	url := c.cfg.TMSBaseURL + path
	attempts := c.cfg.MaxHTTPRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("TMS %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(respBody)))
		// Do not retry 4xx schema/client errors.
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

// SendPostPaymentFeedback delivers lifecycle-accurate pacs.002.001.12 status updates to Tazama.
// Never sends ACCC until capture/settlement is actually confirmed.
func (c *Client) SendPostPaymentFeedback(ctx context.Context, req FeedbackRequest) FeedbackResult {
	isoSts, err := MapPaymentStageToISOTxSts(req.PaymentStage)
	if err != nil {
		c.feedbackFailed.Add(1)
		return FeedbackResult{Delivered: false, Error: err}
	}
	now := req.ServerTime.UTC()
	if now.IsZero() {
		now = c.nowFn()
	}
	e2e := req.EndToEndID
	if e2e == "" {
		_, e2e = c.DeterministicIDs(req.TxID)
	}
	msgID := fmt.Sprintf("PGFB-%s-%s", isoSts, strings.TrimPrefix(e2e, "PGE2E-"))
	doc := BuildPacs002(msgID, req.TxID, e2e, isoSts, req.Currency, now)
	raw, err := json.Marshal(doc)
	if err != nil {
		c.feedbackFailed.Add(1)
		return FeedbackResult{IsoTxSts: isoSts, TazamaMsgID: msgID, EndToEndID: e2e, Error: err}
	}
	if err := ValidatePacs002Schema(raw); err != nil {
		c.feedbackFailed.Add(1)
		return FeedbackResult{IsoTxSts: isoSts, TazamaMsgID: msgID, EndToEndID: e2e, Error: err}
	}
	if err := c.postWithRetry(ctx, EndpointPacs002, raw); err != nil {
		c.feedbackFailed.Add(1)
		c.lastErr.Store(err.Error())
		return FeedbackResult{IsoTxSts: isoSts, TazamaMsgID: msgID, EndToEndID: e2e, Error: err}
	}
	c.feedbackSent.Add(1)
	return FeedbackResult{IsoTxSts: isoSts, TazamaMsgID: msgID, EndToEndID: e2e, Delivered: true}
}

func (c *Client) Health(ctx context.Context) HealthStatus {
	hs := HealthStatus{
		Enabled:         true,
		CircuitState:    c.breaker.State(),
		Evaluations:     c.evalCount.Load(),
		ClearCount:      c.clearCount.Load(),
		AskUserCount:    c.askCount.Load(),
		BlockCount:      c.blockCount.Load(),
		FailureCount:    c.failCount.Load(),
		DelayedDropped:  c.delayedDropped.Load(),
		FeedbackSent:    c.feedbackSent.Load(),
		FeedbackFailed:  c.feedbackFailed.Load(),
		PolicyVersion:   PolicyVersion,
		ContractVersion: "tazama-v4.0.0",
	}
	if v := c.lastErr.Load(); v != nil {
		hs.LastError, _ = v.(string)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.TMSBaseURL+EndpointHealth, nil)
	if err == nil {
		resp, doErr := c.httpClient.Do(req)
		if doErr == nil {
			hs.TMSReachable = resp.StatusCode == http.StatusOK
			_ = resp.Body.Close()
		}
	}
	c.ncMu.RLock()
	hs.NATSConnected = c.nc != nil && c.nc.IsConnected() && c.adjSub != nil && c.adjSub.IsValid()
	c.ncMu.RUnlock()

	switch {
	case hs.TMSReachable && hs.NATSConnected && hs.CircuitState == CircuitClosed:
		hs.Status = "ok"
	case hs.TMSReachable || hs.NATSConnected:
		hs.Status = "degraded"
	default:
		hs.Status = "unavailable"
	}
	return hs
}

func (c *Client) Close() error {
	c.ncMu.Lock()
	defer c.ncMu.Unlock()
	c.closed = true
	if c.nc != nil {
		c.nc.Close()
		c.nc = nil
		c.adjSub = nil
		c.intSub = nil
	}
	return nil
}
