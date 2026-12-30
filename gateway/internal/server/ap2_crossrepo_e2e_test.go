package server_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
)

func runAP2Driver(t *testing.T, ap2Python, driverScript string, req map[string]any) map[string]any {
	t.Helper()
	rawIn, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal driver req: %v", err)
	}
	cmd := exec.Command(ap2Python, driverScript)
	cmd.Stdin = bytes.NewReader(rawIn)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("AP2 driver failed (action=%v): %v\nstdout=%s\nstderr=%s", req["action"], err, stdout.String(), stderr.String())
	}
	outLines := strings.TrimSpace(stdout.String())
	// Use the last JSON line in case AP2 sample emits informational output.
	lines := strings.Split(outLines, "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	var resp map[string]any
	if err := json.Unmarshal([]byte(last), &resp); err != nil {
		t.Fatalf("decode driver stdout JSON: %v\nraw=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	return resp
}

// TestAP2HumanPresentCrossRepoE2E proves all 15 required integration tests against:
// - Real Google AP2 sample role code (C:\dev\AP2)
// - Real PAYGUARD Go gateway (Ed25519 agent auth + WebAuthn consumer session)
// - Real Rust authorization worker (Rules 1–10)
// - Real Python AP2 verifier (payguard_ap2)
// - Real isolated PostgreSQL database (testpg)
// - Real MockProvider call-count assertions
func TestAP2HumanPresentCrossRepoE2E(t *testing.T) {
	ap2Root := `C:\dev\AP2`
	ap2Python := filepath.Join(ap2Root, `.venv`, `Scripts`, `python.exe`)
	if _, err := os.Stat(ap2Python); err != nil {
		t.Skipf("AP2 venv python not found at %s: %v", ap2Python, err)
	}

	env := newDurableEnv(t, server.SecurityConfig{}, true)
	driverScript := filepath.Join(env.root, "integration_tests", "run_ap2_hp_e2e_driver.py")

	tmpDir := t.TempDir()
	ap2TempDB := filepath.Join(tmpDir, "ap2-temp-db")
	_ = os.MkdirAll(ap2TempDB, 0o700)

	// Generate real Ed25519 keypair for the AP2 shopping/MPP agent.
	agtPub, agtPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent Ed25519 key: %v", err)
	}
	agtPrivPath := filepath.Join(tmpDir, "agent_ed25519.seed")
	if err := os.WriteFile(agtPrivPath, []byte(hex.EncodeToString(agtPriv.Seed())), 0o600); err != nil {
		t.Fatalf("write agent key: %v", err)
	}

	// Register Ed25519-authenticated AP2 agent (require_ed25519=true!).
	st, _, raw := env.doJSON(http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               "AGT_AP2_REAL",
		"display_name":           "Google AP2 Shopping Agent",
		"requested_capabilities": []string{"payments:create"},
		"ed25519_key_id":         "ap2-ed25519-v1",
		"ed25519_public_key":     hex.EncodeToString(agtPub),
		"require_ed25519":        true,
	})
	if st != http.StatusCreated {
		t.Fatalf("register Ed25519 AP2 agent failed: %d %s", st, raw)
	}

	// Consumer session via WebAuthn passkey.
	_, aliceTok := env.createUserSession("ap2_e2e_alice")

	baseDriverEnv := map[string]string{
		"TEMP_DB_DIR":                             ap2TempDB,
		"AGENT_PROVIDER_PUBLIC_KEY_PATH":          filepath.Join(ap2TempDB, "agent_provider_signing_key.pub"),
		"MERCHANT_SIGNING_KEY_PATH":               filepath.Join(ap2TempDB, "merchant_signing_key.pem"),
		"MERCHANT_PUBLIC_KEY_PATH":                filepath.Join(ap2TempDB, "merchant_signing_key.pub"),
		"PAYGUARD_ENABLED":                        "true",
		"PAYGUARD_SKIP_MOCK_OTP":                  "true",
		"PAYGUARD_PYTHON_ROOT":                    filepath.Join(env.root, "python"),
		"PAYGUARD_GATEWAY_URL":                    env.ts.URL,
		"PAYGUARD_AGENT_ID":                       "AGT_AP2_REAL",
		"PAYGUARD_AGENT_KEY_ID":                   "ap2-ed25519-v1",
		"PAYGUARD_AGENT_ED25519_PRIVATE_KEY_PATH": agtPrivPath,
		"PAYGUARD_MISSION_ID":                     "MIS_AP2_REAL",
		"PAYGUARD_MISSION_VERSION":                "1",
		"PAYGUARD_USER_PUBLIC_JWK_PATH":           filepath.Join(ap2TempDB, "agent_provider_signing_key.pub"),
		"PAYGUARD_MERCHANT_PUBLIC_JWK_PATH":       filepath.Join(ap2TempDB, "merchant_signing_key.pub"),
		"PAYGUARD_FRONTEND_URL":                   "http://localhost:5173",
	}

	// Generate real AP2 sample user & merchant EC P-256 keys via AP2 roles.
	keysResp := runAP2Driver(t, ap2Python, driverScript, map[string]any{
		"action":   "export_keys",
		"ap2_root": ap2Root,
		"env":      baseDriverEnv,
	})
	merchantJWK := keysResp["merchant_public_jwk"].(map[string]any)

	// Onboard AP2 sample's real merchant_1 with its real EC P-256 public JWK.
	st, _, raw = env.doJSON(http.MethodPost, "/v1/merchants", testAdminToken, map[string]any{
		"merchant_id":         "merchant_1",
		"display_name":        "Generic Merchant",
		"canonical_domain":    "demo-merchant.example",
		"registered_payee_id": "merchant_1",
		"verification_status": "VERIFIED",
		"ap2_public_jwk":      merchantJWK,
	})
	if st != http.StatusCreated {
		t.Fatalf("onboard merchant_1 failed: %d %s", st, raw)
	}

	// Create & approve USD mission requiring AP2 evidence (max item $250, max total $500, drift 3%).
	st, mView, raw := env.doJSON(http.MethodPost, "/v1/missions", aliceTok, map[string]any{
		"mission_id":                            "MIS_AP2_REAL",
		"agent_id":                              "AGT_AP2_REAL",
		"purpose":                               "AP2 Human-Present Card Shopping",
		"currency":                              "USD",
		"max_item_price_paise":                  25000,
		"max_total_paise":                       50000,
		"max_qty_per_tx":                        3,
		"max_total_qty":                         10,
		"verified_merchants_only":               true,
		"first_time_merchant_requires_approval": false,
		"max_price_drift_bps":                   300,
		"expires_in_seconds":                    86400,
		"require_ap2_evidence":                  true,
		"require_seller_quote":                  false,
	})
	if st != http.StatusCreated {
		t.Fatalf("create MIS_AP2_REAL failed: %d %s", st, raw)
	}
	st, _, raw = env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_REAL/approve", aliceTok, map[string]any{
		"expected_version":    1,
		"expected_digest_hex": mView["current_digest_hex"],
	})
	if st != http.StatusOK {
		t.Fatalf("approve MIS_AP2_REAL failed: %d %s", st, raw)
	}
	env.grantCap("AGT_AP2_REAL", "MIS_AP2_REAL", 3600)

	mint := func(extra map[string]any) map[string]any {
		if d := time.Since(env.now()); d > 0 {
			env.advanceTime(d)
		}
		req := map[string]any{
			"action":     "mint",
			"ap2_root":   ap2Root,
			"env":        baseDriverEnv,
			"amount_usd": 100.00,
			"currency":   "USD",
		}
		for k, v := range extra {
			req[k] = v
		}
		return runAP2Driver(t, ap2Python, driverScript, req)
	}
	invoke := func(bundle map[string]any, extra map[string]any) map[string]any {
		if d := time.Since(env.now()); d > 0 {
			env.advanceTime(d)
		}
		req := map[string]any{
			"action":                 "invoke_mpp",
			"ap2_root":               ap2Root,
			"env":                    baseDriverEnv,
			"context_id":             bundle["context_id"],
			"task_id":                "task_" + bundle["checkout_hash"].(string)[:12],
			"payment_mandate_sdjwt":  bundle["payment_mandate_sdjwt"],
			"checkout_mandate_sdjwt": bundle["checkout_mandate_sdjwt"],
			"checkout_hash":          bundle["checkout_hash"],
			"expected_total_minor":   bundle["amount_cents"],
		}
		for k, v := range extra {
			req[k] = v
		}
		return runAP2Driver(t, ap2Python, driverScript, req)
	}

	assertProviderCalls := func(label string, wantAuth, wantCap int) {
		t.Helper()
		if env.prov.AuthorizeCalls() != wantAuth || env.prov.CaptureCalls() != wantCap {
			t.Fatalf("[%s] provider call mismatch: want auth=%d cap=%d, got auth=%d cap=%d",
				label, wantAuth, wantCap, env.prov.AuthorizeCalls(), env.prov.CaptureCalls())
		}
	}

	// Test 1 & 2 & 13: Valid human-present AP2 payment reaches PAYGUARD -> ALLOW -> mock provider -> PaymentReceipt.
	bAllow := mint(map[string]any{"amount_usd": 100.00})
	rAllow := invoke(bAllow, nil)
	if rAllow["state"] != "completed" {
		t.Fatalf("Test 1/2 expected completed ALLOW, got %+v", rAllow)
	}
	pgSum := rAllow["message_data"].(map[string]any)["payguard"].(map[string]any)
	allowTxID := pgSum["payguard_tx_id"].(string)
	if pgSum["payguard_decision"] != "ALLOW" || pgSum["ap2_verified"] != true || pgSum["provider_executed"] != true {
		t.Fatalf("Test 1/2 unexpected payguard summary: %+v", pgSum)
	}
	if pgSum["receipt_signed"] != false {
		t.Fatalf("Test 13 honest signature flag violated: unsigned HP receipt claimed signed")
	}
	rcpt := rAllow["artifacts"].(map[string]any)["ap2.PaymentReceipt"].(map[string]any)
	if rcpt["status"] != "Success" {
		t.Fatalf("Test 13 expected Success PaymentReceipt, got %+v", rcpt)
	}
	if len(rAllow["cp_receipts"].([]any)) != 1 {
		t.Fatalf("Test 13 expected receipt delivered to credentials provider")
	}
	assertProviderCalls("Test 1/2 ALLOW", 1, 1)

	// Test 12: Duplicate request & idempotency replay -> zero extra provider calls.
	rDup := invoke(bAllow, nil)
	pgDup := rDup["message_data"].(map[string]any)["payguard"].(map[string]any)
	if rDup["state"] != "completed" || pgDup["is_idempotent_replay"] != true || pgDup["provider_executed"] != false {
		t.Fatalf("Test 12 expected idempotent replay without provider execution, got %+v", rDup)
	}
	assertProviderCalls("Test 12 Replay", 1, 1)

	// Test 3: AP2 verification failure (tampered PaymentMandate signature) -> BLOCK, 0 provider calls.
	bTamper := mint(map[string]any{"amount_usd": 50.00, "tamper_payment_sig": true})
	rTamper := invoke(bTamper, nil)
	if rTamper["state"] != "failed" {
		t.Fatalf("Test 3 expected failed on tampered sig, got %+v", rTamper)
	}
	assertProviderCalls("Test 3 Tampered Sig", 1, 1)

	// Test 3b: Wrong user issuer key -> BLOCK, 0 provider calls.
	bWrongKey := mint(map[string]any{"amount_usd": 50.00, "wrong_user_key": true})
	rWrongKey := invoke(bWrongKey, nil)
	if rWrongKey["state"] != "failed" {
		t.Fatalf("Test 3b expected failed on wrong user key, got %+v", rWrongKey)
	}
	assertProviderCalls("Test 3b Wrong User Key", 1, 1)

	// Test 4 & 5: Price drift triggers ASK_USER -> user approves -> safe same-tx_id resume -> ALLOW -> executed once.
	bAsk := mint(map[string]any{"amount_usd": 120.00})
	rAsk := invoke(bAsk, map[string]any{"expected_total_minor": 10000}) // $100 quote -> $120 checkout (+20% drift)
	if rAsk["state"] != "input_required" {
		t.Fatalf("Test 4 expected input_required ASK_USER, got %+v", rAsk)
	}
	chal := rAsk["message_data"].(map[string]any)["challenge"].(map[string]any)
	askTxID := chal["tx_id"].(string)
	if chal["type"] != "payguard_approval" {
		t.Fatalf("Test 4 expected payguard_approval challenge, got %+v", chal)
	}
	assertProviderCalls("Test 4 ASK_USER pause", 1, 1)

	// Consumer approves exact paused transaction via authenticated session.
	st, apprView, raw := env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_REAL/approvals", aliceTok, map[string]any{
		"tx_id":              askTxID,
		"checkout_hash":      bAsk["checkout_hash"],
		"merchant_id":        "merchant_1",
		"payee_id":           "merchant_1",
		"amount_paise":       12000,
		"currency":           "USD",
		"expires_in_seconds": 300,
	})
	if st != http.StatusCreated {
		t.Fatalf("Test 5 create approval failed: %d %s", st, raw)
	}
	rResume := invoke(bAsk, map[string]any{
		"expected_total_minor": 10000,
		"is_resume":            true,
		"seed_pending_tx_id":   askTxID,
		"approval_token":       apprView["approval_id"],
	})
	if rResume["state"] != "completed" {
		t.Fatalf("Test 5 expected completed after approved resume, got %+v", rResume)
	}
	pgRes := rResume["message_data"].(map[string]any)["payguard"].(map[string]any)
	if pgRes["payguard_decision"] != "ALLOW" || pgRes["provider_executed"] != true {
		t.Fatalf("Test 5 unexpected resume summary: %+v", pgRes)
	}
	assertProviderCalls("Test 5 Approved Resume", 2, 2)

	// Test 6: Price drift -> user cancels -> resume blocked, 0 provider calls.
	bCancel := mint(map[string]any{"amount_usd": 110.00})
	rCancelAsk := invoke(bCancel, map[string]any{"expected_total_minor": 9000})
	if rCancelAsk["state"] != "input_required" {
		t.Fatalf("Test 6 expected input_required before cancel, got %+v", rCancelAsk)
	}
	cancelTxID := rCancelAsk["message_data"].(map[string]any)["challenge"].(map[string]any)["tx_id"].(string)
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/"+cancelTxID+"/cancel", aliceTok, map[string]any{"reason": "declined"})
	if st != http.StatusOK {
		t.Fatalf("Test 6 cancel failed: %d %s", st, raw)
	}
	rCancelResume := invoke(bCancel, map[string]any{
		"expected_total_minor": 9000,
		"is_resume":            true,
		"seed_pending_tx_id":   cancelTxID,
	})
	if rCancelResume["state"] != "failed" || !strings.Contains(rCancelResume["message_text"].(string), "PAYMENT_CANCELLED_BY_USER") {
		t.Fatalf("Test 6 expected failed PAYMENT_CANCELLED_BY_USER, got %+v", rCancelResume)
	}
	assertProviderCalls("Test 6 User Cancelled", 2, 2)

	// Test 7: Valid AP2 mandate exceeding PAYGUARD item/budget limit -> BLOCK, 0 provider calls, Error receipt.
	bOver := mint(map[string]any{"amount_usd": 300.00}) // exceeds $250 max_item_price_paise
	rOver := invoke(bOver, nil)
	if rOver["state"] != "failed" {
		t.Fatalf("Test 7 expected failed over-budget BLOCK, got %+v", rOver)
	}
	overRcpt := rOver["artifacts"].(map[string]any)["ap2.PaymentReceipt"].(map[string]any)
	if overRcpt["status"] != "Error" {
		t.Fatalf("Test 7 expected Error receipt on BLOCK, got %+v", overRcpt)
	}
	assertProviderCalls("Test 7 Policy BLOCK", 2, 2)

	// Test 8: Invalid checkout hash -> BLOCK, 0 provider calls.
	bBadHash := mint(map[string]any{"amount_usd": 40.00, "checkout_hash_override": "INVALID_HASH_000000000000000000000000000000"})
	rBadHash := invoke(bBadHash, nil)
	if rBadHash["state"] != "failed" {
		t.Fatalf("Test 8 expected failed invalid checkout hash, got %+v", rBadHash)
	}
	assertProviderCalls("Test 8 Invalid Checkout Hash", 2, 2)

	// Test 9: Merchant/payee mismatch -> BLOCK, 0 provider calls.
	bPayee := mint(map[string]any{
		"amount_usd": 40.00,
		"payee_override": map[string]string{
			"id":      "evil_payee_999",
			"name":    "Evil Payee",
			"website": "https://evil.example",
		},
	})
	rPayee := invoke(bPayee, nil)
	if rPayee["state"] != "failed" {
		t.Fatalf("Test 9 expected failed payee mismatch, got %+v", rPayee)
	}
	assertProviderCalls("Test 9 Payee Mismatch", 2, 2)

	// Test 10: Amount tampering (PaymentMandate amount != Checkout JWT total) -> BLOCK, 0 provider calls.
	bAmt := mint(map[string]any{"amount_usd": 40.00, "payment_amount_override": 100})
	rAmt := invoke(bAmt, nil)
	if rAmt["state"] != "failed" {
		t.Fatalf("Test 10 expected failed amount tampering, got %+v", rAmt)
	}
	assertProviderCalls("Test 10 Amount Tampering", 2, 2)

	// Test 10b: Currency mismatch (EUR vs USD mission/checkout) -> BLOCK, 0 provider calls.
	bCurr := mint(map[string]any{"amount_usd": 40.00, "currency": "EUR"})
	rCurr := invoke(bCurr, nil)
	if rCurr["state"] != "failed" {
		t.Fatalf("Test 10b expected failed currency mismatch, got %+v", rCurr)
	}
	assertProviderCalls("Test 10b Currency Mismatch", 2, 2)

	// Test 11: Expired AP2 mandates -> BLOCK, 0 provider calls.
	bExp := mint(map[string]any{"amount_usd": 40.00, "expire_mandates": true})
	rExp := invoke(bExp, nil)
	if rExp["state"] != "failed" {
		t.Fatalf("Test 11 expected failed expired AP2 mandate, got %+v", rExp)
	}
	assertProviderCalls("Test 11 Expired Mandate", 2, 2)

	// Test 11b: Revoked payment permission (capability revoke) -> BLOCK, 0 provider calls.
	st, _, raw = env.doJSON(http.MethodPost, "/v1/agents/AGT_AP2_REAL/capabilities/revoke", aliceTok, map[string]any{
		"mission_id": "MIS_AP2_REAL",
		"scope":      "payments:create",
	})
	if st != http.StatusOK {
		t.Fatalf("Test 11b revoke capability failed: %d %s", st, raw)
	}
	bRev := mint(map[string]any{"amount_usd": 40.00})
	rRev := invoke(bRev, nil)
	if rRev["state"] != "failed" {
		t.Fatalf("Test 11b expected failed revoked capability, got %+v", rRev)
	}
	assertProviderCalls("Test 11b Revoked Capability", 2, 2)

	// Test 14: PostgreSQL persistence across real gateway restart.
	env.restart(true)

	st, allowView, raw := env.doJSON(http.MethodGet, "/v1/payments/"+allowTxID, aliceTok, nil)
	if st != http.StatusOK || allowView["state"] != "SUCCEEDED" || allowView["currency"] != "USD" || allowView["ap2_verified"] != true {
		t.Fatalf("Test 14 persisted ALLOW payment check failed: %d %s", st, raw)
	}
	st, askView, raw := env.doJSON(http.MethodGet, "/v1/payments/"+askTxID, aliceTok, nil)
	if st != http.StatusOK || askView["state"] != "SUCCEEDED" || askView["ap2_verified"] != true {
		t.Fatalf("Test 14 persisted resumed ASK_USER payment check failed: %d %s", st, raw)
	}

	// Test 15: VPEB export of the AP2 transaction & secret redaction check.
	reqEv, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/payments/"+allowTxID+"/evidence", nil)
	reqEv.Header.Set("Authorization", "Bearer "+aliceTok)
	evResp, err := http.DefaultClient.Do(reqEv)
	if err != nil {
		t.Fatalf("Test 15 fetch VPEB evidence: %v", err)
	}
	var evBuf bytes.Buffer
	_, _ = evBuf.ReadFrom(evResp.Body)
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("Test 15 expected 200 VPEB evidence, got %d %s", evResp.StatusCode, evBuf.String())
	}
	evStr := evBuf.String()
	rep, err := evidence.VerifyBundle(evBuf.Bytes(), nil)
	if err != nil || !rep.Valid {
		t.Fatalf("Test 15 VPEB VerifyBundle failed: err=%v rep=%+v", err, rep)
	}
	for _, must := range []string{"CLOSED_CHECKOUT_MANDATE", "CLOSED_PAYMENT_MANDATE", "MERCHANT_CHECKOUT_JWT", "AP2_CORRELATION_RECORDED", "AP2_RECEIPT_RECORDED", "RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION"} {
		if !strings.Contains(evStr, must) {
			t.Fatalf("Test 15 expected VPEB evidence to contain %q", must)
		}
	}
	for _, secret := range []string{"1111000000000000", "fake_cryptogram_abc123"} {
		if strings.Contains(evStr, secret) {
			t.Fatalf("Test 15 SECRET LEAK: VPEB evidence contained raw card secret %q!", secret)
		}
	}
}
