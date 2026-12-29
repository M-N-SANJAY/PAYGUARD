package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/worker"
)

const testAdminToken = "test-admin-secret-token-phase2"

type testGateway struct {
	root   string
	store  *auth.Store
	worker *worker.Client
	ts     *httptest.Server
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, "fixtures", "ap2")); err == nil && st.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate PAYGUARD repo root from %s", dir)
		}
		dir = parent
	}
}

func workerBinPath(t *testing.T, root string) string {
	t.Helper()
	for _, name := range []string{"payguard.exe", "payguard"} {
		p := filepath.Join(root, "target", "debug", name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Fatalf("compiled payguard binary not found under %s/target/debug (run cargo build --workspace)", root)
	return ""
}

func pythonBinPath(t *testing.T, root string) string {
	t.Helper()
	candidates := []string{
		filepath.Join(root, ".venv", "Scripts", "python.exe"),
		filepath.Join(root, ".venv", "bin", "python"),
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Fatalf("workspace venv python not found under %s/.venv", root)
	return ""
}

func newTestGateway(t *testing.T, providerMode string) *testGateway {
	t.Helper()
	root := findRepoRoot(t)
	wc, err := worker.Start(worker.Config{
		WorkerBin:     workerBinPath(t, root),
		WorkspaceRoot: root,
		ProviderMode:  providerMode,
		CallTimeout:   30 * time.Second,
		Stderr:        io.Discard,
	})
	if err != nil {
		t.Fatalf("start rust worker: %v", err)
	}
	store, err := auth.NewStore(testAdminToken)
	if err != nil {
		_ = wc.Close()
		t.Fatalf("new store: %v", err)
	}
	srv := server.New(store, wc, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = wc.Close()
	})
	return &testGateway{root: root, store: store, worker: wc, ts: ts}
}

func (g *testGateway) doJSON(t *testing.T, method, path, bearer string, body any) (int, map[string]any, string) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, g.ts.URL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var parsed map[string]any
	_ = json.Unmarshal(rawResp, &parsed)
	return resp.StatusCode, parsed, string(rawResp)
}

func (g *testGateway) registerAgent(t *testing.T, agentID, displayName string) string {
	t.Helper()
	status, body, raw := g.doJSON(t, http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               agentID,
		"display_name":           displayName,
		"requested_capabilities": []string{auth.CapabilityPaymentsCreate},
	})
	if status != http.StatusCreated {
		t.Fatalf("register %s failed: status=%d body=%s", agentID, status, raw)
	}
	tok, ok := body["agent_credential"].(string)
	if !ok || tok == "" {
		t.Fatalf("missing agent_credential in %s", raw)
	}
	return tok
}

func (g *testGateway) grantCap(t *testing.T, agentID, missionID string) {
	t.Helper()
	status, _, raw := g.doJSON(t, http.MethodPost, "/v1/agents/"+agentID+"/capabilities/grant", testAdminToken, map[string]any{
		"mission_id":         missionID,
		"scope":              auth.CapabilityPaymentsCreate,
		"expires_in_seconds": 3600,
	})
	if status != http.StatusCreated {
		t.Fatalf("grant %s/%s failed: status=%d body=%s", agentID, missionID, status, raw)
	}
}

func (g *testGateway) workerRequests(t *testing.T) uint64 {
	t.Helper()
	h, err := g.worker.Health()
	if err != nil {
		t.Fatalf("worker health: %v", err)
	}
	return h.RequestsProcessed
}

func validAuthPayload(txID, idemKey, claimedAgent, missionID string, unitPrice uint64, qty uint32) map[string]any {
	total := unitPrice * uint64(qty)
	m := map[string]any{
		"tx_id":                    txID,
		"idempotency_key":          idemKey,
		"mission_id":               missionID,
		"expected_mission_version": 1,
		"merchant_id":              "MERCHANT_AMAZON_IN",
		"checkout_domain":          "https://amazon.in",
		"payee_id":                 "PAYEE_AMAZON_IN_001",
		"currency":                 "INR",
		"expected_total_paise":     total,
		"line_items": []map[string]any{
			{
				"item_id":          "TKT-CONCERT-STD",
				"title":            "Concert Ticket Standard",
				"quantity":         qty,
				"unit_price_paise": unitPrice,
			},
		},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": total,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []map[string]any{},
			"discount_paise":       0,
			"final_payable_paise":  total,
		},
		"checkout_hash": "chk_" + txID,
	}
	if claimedAgent != "" {
		m["claimed_agent_id"] = claimedAgent
	}
	return m
}

func containsReason(body map[string]any, want string) bool {
	codes, ok := body["reason_codes"].([]any)
	if !ok {
		return false
	}
	for _, c := range codes {
		if s, ok := c.(string); ok && s == want {
			return true
		}
	}
	return false
}

func generateFreshAP2Bundle(t *testing.T, root, txID string, unitPricePaise uint64, qty uint32) (json.RawMessage, string) {
	t.Helper()
	py := pythonBinPath(t, root)
	script := fmt.Sprintf(`
import json, time
from payguard_ap2.fixtures import build_autonomous_ap2_bundle, default_concert_ticket_line_item
from ap2.sdk.utils import compute_sha256_b64url
now = int(time.time())
item = default_concert_ticket_line_item(quantity=%d, unit_price_minor=%d)
bundle = build_autonomous_ap2_bundle(
    request_id="gw-ap2-%s",
    tx_id="%s",
    checkout_id="chk_gw_%s",
    line_items=[item],
    issued_at_unix_ts=now - 30,
    expires_at_unix_ts=now + 600,
    evaluation_unix_ts=now,
)
print(json.dumps({
    "bundle": json.loads(bundle.model_dump_json()),
    "checkout_hash": compute_sha256_b64url(bundle.artifacts.checkout_jwt),
}))
`, qty, unitPricePaise, txID, txID, txID)
	cmd := exec.Command(py, "-c", script)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("python AP2 bundle generation failed: %v stderr=%s", err, string(ee.Stderr))
		}
		t.Fatalf("python AP2 bundle generation failed: %v", err)
	}
	var parsed struct {
		Bundle       json.RawMessage `json:"bundle"`
		CheckoutHash string          `json:"checkout_hash"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal generated AP2 output: %v raw=%s", err, string(out))
	}
	return parsed.Bundle, parsed.CheckoutHash
}

func Test01_RegisteredAgentWithActiveCapabilityReachesRust(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Concert Ticket Assistant")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_01", "ID_GW_01", "AGENT_001", "MISSION_001", 50_000, 1))
	if status != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", status, raw)
	}
	if body["decision"] != "ALLOW" {
		t.Fatalf("want ALLOW, got %s", raw)
	}
	if body["permit_issued"] != true {
		t.Fatalf("want permit_issued=true, got %s", raw)
	}
	if body["settlement_status"] != "NOT_SETTLED" {
		t.Fatalf("want NOT_SETTLED, got %s", raw)
	}
	permit, ok := body["permit"].(map[string]any)
	if !ok {
		t.Fatalf("expected permit summary: %s", raw)
	}
	if _, leaked := permit["hmac_tag_hex"]; leaked {
		t.Fatalf("permit HMAC tag must NOT be exposed to agent: %s", raw)
	}
}

func Test02_UnregisteredAgentRejectedBeforeRust(t *testing.T) {
	gw := newTestGateway(t, "approve")
	before := gw.workerRequests(t)
	status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", "pg_agent_unknown_token",
		validAuthPayload("TX_GW_02", "ID_GW_02", "AGENT_GHOST", "MISSION_001", 50_000, 1))
	after := gw.workerRequests(t)
	if status != http.StatusUnauthorized || body["decision"] != "BLOCK" {
		t.Fatalf("want 401 BLOCK, got %d: %s", status, raw)
	}
	// Only the two Health() probes ran (before and after).
	if after != before+1 {
		t.Fatalf("request must not reach Rust worker: before=%d after=%d", before, after)
	}
}

func Test03_InvalidBearerTokenRejected(t *testing.T) {
	gw := newTestGateway(t, "approve")
	cases := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"basic_scheme", "Basic dXNlcjpwYXNz", http.StatusUnauthorized},
		{"empty_bearer", "Bearer ", http.StatusUnauthorized},
		{"bogus_token", "Bearer invalid_123", http.StatusUnauthorized},
		{"admin_token_on_agent_endpoint", "Bearer " + testAdminToken, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawBytes, _ := json.Marshal(validAuthPayload("TX_GW_03", "ID_GW_03", "AGENT_001", "MISSION_001", 50_000, 1))
			req, _ := http.NewRequest(http.MethodPost, gw.ts.URL+"/v1/payments/authorize", bytes.NewReader(rawBytes))
			req.Header.Set("Content-Type", "application/json")
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("want %d, got %d: %s", tc.wantStatus, resp.StatusCode, string(b))
			}
		})
	}
}

func Test04_AgentIdentitySpoofingRejected(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_04", "ID_GW_04", "AGENT_002", "MISSION_001", 50_000, 1))
	if status != http.StatusForbidden || body["error_code"] != "AGENT_IDENTITY_SPOOFING" {
		t.Fatalf("want 403 AGENT_IDENTITY_SPOOFING, got %d: %s", status, raw)
	}
}

func Test05_AgentSelfRegistrationRejected(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")

	statusUnauth, _, rawUnauth := gw.doJSON(t, http.MethodPost, "/v1/agents/register", "", map[string]any{
		"agent_id":               "AGENT_EVIL_1",
		"display_name":           "Evil",
		"requested_capabilities": []string{auth.CapabilityPaymentsCreate},
	})
	if statusUnauth != http.StatusUnauthorized {
		t.Fatalf("want 401 unauth register, got %d: %s", statusUnauth, rawUnauth)
	}

	statusAgent, body, rawAgent := gw.doJSON(t, http.MethodPost, "/v1/agents/register", tok, map[string]any{
		"agent_id":               "AGENT_EVIL_2",
		"display_name":           "Evil",
		"requested_capabilities": []string{auth.CapabilityPaymentsCreate},
	})
	if statusAgent != http.StatusForbidden || body["error_code"] != "ADMIN_AUTHORITY_REQUIRED" {
		t.Fatalf("want 403 ADMIN_AUTHORITY_REQUIRED, got %d: %s", statusAgent, rawAgent)
	}
}

func Test06_AgentSelfGrantAndCrossAgentRevokeRejected(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok1 := gw.registerAgent(t, "AGENT_001", "Agent One")
	tok2 := gw.registerAgent(t, "AGENT_002", "Agent Two")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	stGrant, bodyGrant, rawGrant := gw.doJSON(t, http.MethodPost, "/v1/agents/AGENT_002/capabilities/grant", tok2, map[string]any{
		"mission_id": "MISSION_001",
		"scope":      auth.CapabilityPaymentsCreate,
	})
	if stGrant != http.StatusForbidden || bodyGrant["error_code"] != "ADMIN_AUTHORITY_REQUIRED" {
		t.Fatalf("want 403 on self-grant, got %d: %s", stGrant, rawGrant)
	}

	stRevoke, bodyRevoke, rawRevoke := gw.doJSON(t, http.MethodPost, "/v1/agents/AGENT_001/capabilities/revoke", tok2, map[string]any{
		"mission_id": "MISSION_001",
	})
	if stRevoke != http.StatusForbidden || bodyRevoke["error_code"] != "ADMIN_AUTHORITY_REQUIRED" {
		t.Fatalf("want 403 on cross-agent revoke, got %d: %s", stRevoke, rawRevoke)
	}
	_ = tok1
}

func Test07_MissingPaymentCapabilityRejectedBeforeRust(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	before := gw.workerRequests(t)

	status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_07", "ID_GW_07", "AGENT_001", "MISSION_001", 50_000, 1))
	after := gw.workerRequests(t)
	if status != http.StatusForbidden || body["error_code"] != "CAPABILITY_NOT_GRANTED" {
		t.Fatalf("want 403 CAPABILITY_NOT_GRANTED, got %d: %s", status, raw)
	}
	if after != before+1 {
		t.Fatalf("missing capability must block before Rust worker: before=%d after=%d", before, after)
	}
}

func Test08_CapabilityBoundToDifferentMissionRejected(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_OTHER")

	status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_08", "ID_GW_08", "AGENT_001", "MISSION_001", 50_000, 1))
	if status != http.StatusForbidden || body["error_code"] != "CAPABILITY_MISSION_MISMATCH" {
		t.Fatalf("want 403 CAPABILITY_MISSION_MISMATCH, got %d: %s", status, raw)
	}
}

func Test09_RevokedCapabilityBlocksSubsequentAuthorization(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	st1, b1, r1 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_09_A", "ID_GW_09_A", "AGENT_001", "MISSION_001", 50_000, 1))
	if st1 != http.StatusOK || b1["decision"] != "ALLOW" {
		t.Fatalf("expected ALLOW before revoke, got %d: %s", st1, r1)
	}

	stRev, _, rRev := gw.doJSON(t, http.MethodPost, "/v1/agents/AGENT_001/capabilities/revoke", testAdminToken, map[string]any{
		"mission_id": "MISSION_001",
		"reason":     "test revocation",
	})
	if stRev != http.StatusOK {
		t.Fatalf("revoke failed: %d %s", stRev, rRev)
	}

	before := gw.workerRequests(t)
	st2, b2, r2 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_09_B", "ID_GW_09_B", "AGENT_001", "MISSION_001", 50_000, 1))
	after := gw.workerRequests(t)
	if st2 != http.StatusForbidden || b2["error_code"] != "CAPABILITY_REVOKED" {
		t.Fatalf("want 403 CAPABILITY_REVOKED after revoke, got %d: %s", st2, r2)
	}
	if after != before+1 {
		t.Fatalf("revoked capability must block before Rust worker: before=%d after=%d", before, after)
	}
}

func Test10_TrustedTimeInjectionRejectedAndForgedAp2TimestampIgnored(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	// Part A: Top-level trusted timestamp injection rejected at HTTP boundary.
	for _, field := range []string{"evaluation_unix_ts", "trusted_now"} {
		payload := validAuthPayload("TX_GW_10_"+field, "ID_GW_10_"+field, "AGENT_001", "MISSION_001", 50_000, 1)
		payload[field] = 1777633200
		status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, payload)
		if status != http.StatusBadRequest || body["decision"] != "BLOCK" {
			t.Fatalf("field %s must be rejected 400 BLOCK, got %d: %s", field, status, raw)
		}
	}

	// Part B: Expired May 1, 2026 AP2 fixture with forged in-window evaluation_unix_ts
	// is overwritten with real host UTC time by Rust and blocked as AP2_VERIFICATION_FAILED.
	rawFixture, err := os.ReadFile(filepath.Join(gw.root, "fixtures", "ap2", "valid_autonomous_bundle.json"))
	if err != nil {
		t.Fatalf("read expired fixture: %v", err)
	}
	var bundleObj map[string]any
	if err := json.Unmarshal(rawFixture, &bundleObj); err != nil {
		t.Fatalf("parse expired fixture: %v", err)
	}
	payload := validAuthPayload("TX_AP2_AUTO_001", "ID_GW_10_AP2", "AGENT_001", "MISSION_001", 50_000, 2)
	payload["ap2_bundle"] = bundleObj
	status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, payload)
	if status != http.StatusOK || body["decision"] != "BLOCK" || !containsReason(body, "AP2_VERIFICATION_FAILED") {
		t.Fatalf("expired AP2 fixture must BLOCK with AP2_VERIFICATION_FAILED, got %d: %s", status, raw)
	}
}

func Test11_FabricatedPermitOrAllowDecisionRejected(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	for _, bad := range []map[string]any{
		{"decision": "ALLOW"},
		{"permit": map[string]any{"permit_id": "PMT_FAKE"}},
		{"authenticated": true},
	} {
		payload := validAuthPayload("TX_GW_11", "ID_GW_11", "AGENT_001", "MISSION_001", 50_000, 1)
		for k, v := range bad {
			payload[k] = v
		}
		status, body, raw := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, payload)
		if status != http.StatusBadRequest || body["decision"] != "BLOCK" {
			t.Fatalf("fabricated field %v must be rejected 400 BLOCK, got %d: %s", bad, status, raw)
		}
	}

	// Fabricated permit sent in /dispatch body is rejected 400.
	stBadDisp, _, rBadDisp := gw.doJSON(t, http.MethodPost, "/v1/payments/TX_FAKE/dispatch", tok, map[string]any{
		"permit_id":    "PMT_FAKE",
		"hmac_tag_hex": "deadbeef",
	})
	if stBadDisp != http.StatusBadRequest {
		t.Fatalf("fabricated dispatch body must return 400, got %d: %s", stBadDisp, rBadDisp)
	}

	// Dispatching an unauthorized tx_id with empty body is rejected by Rust with 0 provider calls.
	stMiss, bodyMiss, rawMiss := gw.doJSON(t, http.MethodPost, "/v1/payments/TX_NEVER_AUTHORIZED/dispatch", tok, nil)
	if stMiss != http.StatusOK || bodyMiss["outcome"] != "BLOCKED" || bodyMiss["reason_code"] != "PERMIT_NOT_FOUND" {
		t.Fatalf("want BLOCKED PERMIT_NOT_FOUND, got %d: %s", stMiss, rawMiss)
	}
	if bodyMiss["provider_calls_received"] != float64(0) {
		t.Fatalf("expected 0 provider calls, got %s", rawMiss)
	}
}

func Test12_DuplicateTransactionPreservesRustIdempotency(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	req := validAuthPayload("TX_GW_12", "ID_GW_12", "AGENT_001", "MISSION_001", 50_000, 1)
	st1, b1, r1 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, req)
	if st1 != http.StatusOK || b1["decision"] != "ALLOW" {
		t.Fatalf("first authorize failed: %d %s", st1, r1)
	}
	p1 := b1["permit"].(map[string]any)["permit_id"].(string)

	st2, b2, r2 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, req)
	if st2 != http.StatusOK || b2["decision"] != "ALLOW" || b2["is_idempotent_replay"] != true {
		t.Fatalf("expected idempotent replay, got %d: %s", st2, r2)
	}
	p2 := b2["permit"].(map[string]any)["permit_id"].(string)
	if p1 != p2 {
		t.Fatalf("expected same permit_id on idempotent retry: %s != %s", p1, p2)
	}

	mutated := validAuthPayload("TX_GW_12", "ID_GW_12", "AGENT_001", "MISSION_001", 60_000, 1)
	st3, b3, r3 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, mutated)
	if st3 != http.StatusOK || b3["decision"] != "BLOCK" || !containsReason(b3, "DUPLICATE_KEY_PARAMETER_MISMATCH") {
		t.Fatalf("mutated retry must BLOCK DUPLICATE_KEY_PARAMETER_MISMATCH, got %d: %s", st3, r3)
	}
}

func Test13_Ap2MandateReplayPreservesSingleUseProtection(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	bundleRaw, chkHash := generateFreshAP2Bundle(t, gw.root, "TX_GW_AP2_1", 50_000, 1)
	var bundleObj map[string]any
	if err := json.Unmarshal(bundleRaw, &bundleObj); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}

	req1 := validAuthPayload("TX_GW_AP2_1", "ID_GW_AP2_1", "AGENT_001", "MISSION_001", 50_000, 1)
	req1["checkout_hash"] = chkHash
	req1["ap2_bundle"] = bundleObj
	st1, b1, r1 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, req1)
	if st1 != http.StatusOK || b1["decision"] != "ALLOW" || b1["ap2_verified"] != true {
		t.Fatalf("first AP2 request should ALLOW with ap2_verified=true, got %d: %s", st1, r1)
	}

	// Reuse the exact same AP2 mandate artifacts under a NEW tx_id and NEW idempotency key.
	bundleObj2 := make(map[string]any, len(bundleObj))
	for k, v := range bundleObj {
		bundleObj2[k] = v
	}
	bundleObj2["tx_id"] = "TX_GW_AP2_2"
	bundleObj2["request_id"] = "gw-ap2-TX_GW_AP2_2"
	req2 := validAuthPayload("TX_GW_AP2_2", "ID_GW_AP2_2", "AGENT_001", "MISSION_001", 50_000, 1)
	req2["checkout_hash"] = chkHash
	req2["ap2_bundle"] = bundleObj2
	st2, b2, r2 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok, req2)
	if st2 != http.StatusOK || b2["decision"] != "BLOCK" || !containsReason(b2, "AP2_MANDATE_ALREADY_CONSUMED") {
		t.Fatalf("AP2 mandate replay must BLOCK AP2_MANDATE_ALREADY_CONSUMED, got %d: %s", st2, r2)
	}
	if b2["permit_issued"] != false {
		t.Fatalf("replayed mandate must not issue a permit: %s", r2)
	}
}

func Test14_ProviderDispatchOnlyThroughRustWorker(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	stAuth, bAuth, rAuth := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_14", "ID_GW_14", "AGENT_001", "MISSION_001", 50_000, 1))
	if stAuth != http.StatusOK || bAuth["decision"] != "ALLOW" || bAuth["settlement_status"] != "NOT_SETTLED" {
		t.Fatalf("authorize failed: %d %s", stAuth, rAuth)
	}
	h, err := gw.worker.Health()
	if err != nil || h.ProviderCallsReceived != 0 {
		t.Fatalf("authorize must NOT call provider: err=%v health=%+v", err, h)
	}

	stD1, bD1, rD1 := gw.doJSON(t, http.MethodPost, "/v1/payments/TX_GW_14/dispatch", tok, map[string]any{})
	if stD1 != http.StatusOK || bD1["outcome"] != "PROVIDER_AUTHORIZED" {
		t.Fatalf("dispatch 1 failed: %d %s", stD1, rD1)
	}
	if bD1["provider_calls_received"] != float64(1) {
		t.Fatalf("expected provider_calls_received=1, got %s", rD1)
	}
	if !strings.HasPrefix(bD1["provider_ref"].(string), "SIM_REF_") {
		t.Fatalf("expected simulated provider ref, got %s", rD1)
	}

	stD2, bD2, rD2 := gw.doJSON(t, http.MethodPost, "/v1/payments/TX_GW_14/dispatch", tok, nil)
	if stD2 != http.StatusOK || bD2["outcome"] != "BLOCKED" || bD2["reason_code"] != "PERMIT_ALREADY_CAPTURED" {
		t.Fatalf("second dispatch must be blocked, got %d: %s", stD2, rD2)
	}
	if bD2["provider_calls_received"] != float64(1) {
		t.Fatalf("second dispatch must not invoke provider again: %s", rD2)
	}
}

func Test15_WorkerFailureFailsClosedWithNoProviderDispatch(t *testing.T) {
	gw := newTestGateway(t, "approve")
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	stAuth, bAuth, rAuth := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_15", "ID_GW_15", "AGENT_001", "MISSION_001", 50_000, 1))
	if stAuth != http.StatusOK || bAuth["decision"] != "ALLOW" {
		t.Fatalf("authorize before kill failed: %d %s", stAuth, rAuth)
	}

	gw.worker.KillForTest()

	stH, bH, rH := gw.doJSON(t, http.MethodGet, "/healthz", "", nil)
	if stH != http.StatusServiceUnavailable || bH["error_code"] != "WORKER_UNAVAILABLE" {
		t.Fatalf("expected 503 healthz after kill, got %d: %s", stH, rH)
	}

	stA, bA, rA := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_15_B", "ID_GW_15_B", "AGENT_001", "MISSION_001", 50_000, 1))
	if stA != http.StatusServiceUnavailable || bA["decision"] != "BLOCK" || bA["permit_issued"] != false {
		t.Fatalf("expected 503 BLOCK authorize after kill, got %d: %s", stA, rA)
	}

	stD, bD, rD := gw.doJSON(t, http.MethodPost, "/v1/payments/TX_GW_15/dispatch", tok, nil)
	if stD != http.StatusServiceUnavailable || bD["decision"] != "BLOCK" {
		t.Fatalf("expected 503 BLOCK dispatch after kill, got %d: %s", stD, rD)
	}
}

func Test16_PersistentWorkerPreservesBudgetAcrossSequentialRequests(t *testing.T) {
	gw := newTestGateway(t, "approve")
	h1, err := gw.worker.Health()
	if err != nil {
		t.Fatalf("health 1: %v", err)
	}
	tok := gw.registerAgent(t, "AGENT_001", "Agent One")
	gw.grantCap(t, "AGENT_001", "MISSION_001")

	st1, b1, r1 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_16_1", "ID_GW_16_1", "AGENT_001", "MISSION_001", 75_000, 1))
	if st1 != http.StatusOK || b1["decision"] != "ALLOW" {
		t.Fatalf("tx1 should ALLOW: %d %s", st1, r1)
	}

	st2, b2, r2 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_16_2", "ID_GW_16_2", "AGENT_001", "MISSION_001", 80_000, 1))
	if st2 != http.StatusOK || b2["decision"] != "ALLOW" {
		t.Fatalf("tx2 should ALLOW: %d %s", st2, r2)
	}

	st3, b3, r3 := gw.doJSON(t, http.MethodPost, "/v1/payments/authorize", tok,
		validAuthPayload("TX_GW_16_3", "ID_GW_16_3", "AGENT_001", "MISSION_001", 20_000, 1))
	if st3 != http.StatusOK || b3["decision"] != "BLOCK" {
		t.Fatalf("tx3 should BLOCK: %d %s", st3, r3)
	}
	if !containsReason(b3, "CUMULATIVE_BUDGET_EXCEEDED") || !containsReason(b3, "CUMULATIVE_QUANTITY_EXCEEDED") {
		t.Fatalf("tx3 should hit cumulative budget & qty limits: %s", r3)
	}

	m, err := gw.worker.InspectMission("MISSION_001")
	if err != nil {
		t.Fatalf("inspect mission: %v", err)
	}
	if m.CurrentlyReservedPaise != 155_000 || m.ReservedQuantity != 2 {
		t.Fatalf("unexpected ledger state: %+v", m)
	}

	h2, err := gw.worker.Health()
	if err != nil {
		t.Fatalf("health 2: %v", err)
	}
	if h1.WorkerInstanceID != h2.WorkerInstanceID {
		t.Fatalf("expected same persistent worker instance: %s != %s", h1.WorkerInstanceID, h2.WorkerInstanceID)
	}
}
