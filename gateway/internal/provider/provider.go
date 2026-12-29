package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// ErrProviderTimeout indicates an ambiguous provider transport failure or timeout.
// Callers MUST treat this as UNKNOWN, retain holds, and prohibit blind retries.
var ErrProviderTimeout = errors.New("payment provider timeout (outcome unknown)")

// Simulated-only mode values. No real bank or UPI integration exists in Batch 2.
const (
	ModeApprove        = "approve"
	ModeDecline        = "decline"
	ModeTimeout        = "timeout"
	ModeCaptureTimeout = "capture_timeout"
	ModeCaptureDecline = "capture_decline"
)

// Authoritative provider status values returned by QueryStatus.
const (
	StatusAuthorized        = "AUTHORIZED"
	StatusCaptured          = "CAPTURED"
	StatusDeclined          = "DECLINED"
	StatusNotFoundConfirmed = "NOT_FOUND_CONFIRMED"
	StatusPending           = "PENDING"
)

type AuthorizeRequest struct {
	IdempotencyKey string
	TxID           string
	PermitID       string
	MerchantID     string
	PayeeID        string
	AmountPaise    int64
	Currency       string
}

type AuthorizeResult struct {
	Approved    bool
	ProviderRef string
	Code        string
	Message     string
}

type CaptureRequest struct {
	IdempotencyKey string
	TxID           string
	PermitID       string
	ProviderRef    string
	AmountPaise    int64
	Currency       string
}

type CaptureResult struct {
	Captured   bool
	CaptureRef string
	Code       string
	Message    string
}

type StatusResult struct {
	Status      string
	ProviderRef string
	CaptureRef  string
	Code        string
}

// Provider defines the external payment provider interface with idempotency and status query.
type Provider interface {
	Authorize(ctx context.Context, req AuthorizeRequest) (AuthorizeResult, error)
	Capture(ctx context.Context, req CaptureRequest) (CaptureResult, error)
	QueryStatus(ctx context.Context, providerIdempotencyKey, providerRef string) (StatusResult, error)
}

type txRecord struct {
	status      string
	providerRef string
	captureRef  string
	code        string
	amountPaise int64
	currency    string
}

// MockProvider is a deterministic, thread-safe simulated provider supporting scripted outcomes,
// provider-side idempotency, fault injection, and authoritative status recovery queries.
//
// NOTE: This is strictly a simulated provider — NOT a real bank or UPI integration.
type MockProvider struct {
	mu             sync.Mutex
	mode           string
	byIdemKey      map[string]*txRecord
	byProviderRef  map[string]*txRecord
	authScripts    map[string]func(AuthorizeRequest) (AuthorizeResult, error)
	capScripts     map[string]func(CaptureRequest) (CaptureResult, error)
	statusScripts  map[string]func(string, string) (StatusResult, error)
	authorizeCalls int
	captureCalls   int
	queryCalls     int
}

func NewMockProvider(mode string) *MockProvider {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = ModeApprove
	}
	return &MockProvider{
		mode:          m,
		byIdemKey:     make(map[string]*txRecord),
		byProviderRef: make(map[string]*txRecord),
		authScripts:   make(map[string]func(AuthorizeRequest) (AuthorizeResult, error)),
		capScripts:    make(map[string]func(CaptureRequest) (CaptureResult, error)),
		statusScripts: make(map[string]func(string, string) (StatusResult, error)),
	}
}

func (p *MockProvider) SetMode(mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = strings.ToLower(strings.TrimSpace(mode))
}

func (p *MockProvider) Mode() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

func (p *MockProvider) ScriptAuthorize(txID string, fn func(AuthorizeRequest) (AuthorizeResult, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.authScripts[txID] = fn
}

func (p *MockProvider) ScriptCapture(txID string, fn func(CaptureRequest) (CaptureResult, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.capScripts[txID] = fn
}

func (p *MockProvider) ScriptQueryStatus(keyOrRef string, fn func(string, string) (StatusResult, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.statusScripts[keyOrRef] = fn
}

// SeedRecord pre-populates simulated provider truth (for crash recovery tests).
func (p *MockProvider) SeedRecord(idemKey, providerRef, captureRef, status, code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec := &txRecord{
		status:      status,
		providerRef: providerRef,
		captureRef:  captureRef,
		code:        code,
	}
	if idemKey != "" {
		p.byIdemKey[idemKey] = rec
	}
	if providerRef != "" {
		p.byProviderRef[providerRef] = rec
	}
}

func (p *MockProvider) AuthorizeCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.authorizeCalls
}
func (p *MockProvider) CaptureCalls() int { p.mu.Lock(); defer p.mu.Unlock(); return p.captureCalls }
func (p *MockProvider) QueryCalls() int   { p.mu.Lock(); defer p.mu.Unlock(); return p.queryCalls }
func (p *MockProvider) TotalCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.authorizeCalls + p.captureCalls
}

func (p *MockProvider) Authorize(_ context.Context, req AuthorizeRequest) (AuthorizeResult, error) {
	p.mu.Lock()
	p.authorizeCalls++
	if script, ok := p.authScripts[req.TxID]; ok {
		p.mu.Unlock()
		return script(req)
	}
	if existing, ok := p.byIdemKey[req.IdempotencyKey]; ok {
		defer p.mu.Unlock()
		switch existing.status {
		case StatusAuthorized, StatusCaptured:
			return AuthorizeResult{Approved: true, ProviderRef: existing.providerRef}, nil
		case StatusDeclined:
			return AuthorizeResult{Approved: false, Code: existing.code, Message: "cached decline"}, nil
		default:
			return AuthorizeResult{}, ErrProviderTimeout
		}
	}
	mode := p.mode
	p.mu.Unlock()

	switch mode {
	case ModeDecline:
		rec := &txRecord{status: StatusDeclined, code: "INSUFFICIENT_FUNDS", amountPaise: req.AmountPaise, currency: req.Currency}
		p.mu.Lock()
		p.byIdemKey[req.IdempotencyKey] = rec
		p.mu.Unlock()
		return AuthorizeResult{
			Approved: false,
			Code:     "INSUFFICIENT_FUNDS",
			Message:  "Simulated provider declined payment due to insufficient funds",
		}, nil
	case ModeTimeout:
		// Simulate ambiguous outcome: provider state is PENDING/unknown at timeout time.
		rec := &txRecord{status: StatusPending, amountPaise: req.AmountPaise, currency: req.Currency}
		p.mu.Lock()
		p.byIdemKey[req.IdempotencyKey] = rec
		p.mu.Unlock()
		return AuthorizeResult{}, ErrProviderTimeout
	default:
		ref := fmt.Sprintf("SIM_REF_%s", req.PermitID)
		rec := &txRecord{status: StatusAuthorized, providerRef: ref, amountPaise: req.AmountPaise, currency: req.Currency}
		p.mu.Lock()
		p.byIdemKey[req.IdempotencyKey] = rec
		p.byProviderRef[ref] = rec
		p.mu.Unlock()
		return AuthorizeResult{Approved: true, ProviderRef: ref}, nil
	}
}

func (p *MockProvider) Capture(_ context.Context, req CaptureRequest) (CaptureResult, error) {
	p.mu.Lock()
	p.captureCalls++
	if script, ok := p.capScripts[req.TxID]; ok {
		p.mu.Unlock()
		return script(req)
	}
	mode := p.mode
	rec := p.byProviderRef[req.ProviderRef]
	if rec == nil {
		rec = p.byIdemKey[req.IdempotencyKey]
	}
	if rec != nil && rec.status == StatusCaptured {
		ref := rec.captureRef
		p.mu.Unlock()
		return CaptureResult{Captured: true, CaptureRef: ref}, nil
	}
	p.mu.Unlock()

	switch mode {
	case ModeCaptureDecline:
		p.mu.Lock()
		if rec != nil {
			rec.status = StatusDeclined
			rec.code = "CAPTURE_DECLINED"
		}
		p.mu.Unlock()
		return CaptureResult{Captured: false, Code: "CAPTURE_DECLINED", Message: "Simulated capture declined"}, nil
	case ModeCaptureTimeout:
		p.mu.Lock()
		if rec != nil {
			rec.status = StatusPending
		}
		p.mu.Unlock()
		return CaptureResult{}, ErrProviderTimeout
	default:
		capRef := fmt.Sprintf("SIM_CAP_%s", req.PermitID)
		p.mu.Lock()
		if rec == nil {
			rec = &txRecord{providerRef: req.ProviderRef, amountPaise: req.AmountPaise, currency: req.Currency}
			if req.ProviderRef != "" {
				p.byProviderRef[req.ProviderRef] = rec
			}
		}
		rec.status = StatusCaptured
		rec.captureRef = capRef
		if req.IdempotencyKey != "" {
			p.byIdemKey[req.IdempotencyKey] = rec
		}
		p.mu.Unlock()
		return CaptureResult{Captured: true, CaptureRef: capRef}, nil
	}
}

func (p *MockProvider) QueryStatus(_ context.Context, providerIdempotencyKey, providerRef string) (StatusResult, error) {
	p.mu.Lock()
	p.queryCalls++
	if fn, ok := p.statusScripts[providerIdempotencyKey]; ok {
		p.mu.Unlock()
		return fn(providerIdempotencyKey, providerRef)
	}
	if providerRef != "" {
		if fn, ok := p.statusScripts[providerRef]; ok {
			p.mu.Unlock()
			return fn(providerIdempotencyKey, providerRef)
		}
	}
	var rec *txRecord
	if providerIdempotencyKey != "" {
		rec = p.byIdemKey[providerIdempotencyKey]
	}
	if rec == nil && providerRef != "" {
		rec = p.byProviderRef[providerRef]
	}
	if rec == nil {
		p.mu.Unlock()
		return StatusResult{Status: StatusNotFoundConfirmed}, nil
	}
	res := StatusResult{
		Status:      rec.status,
		ProviderRef: rec.providerRef,
		CaptureRef:  rec.captureRef,
		Code:        rec.code,
	}
	p.mu.Unlock()
	return res, nil
}
