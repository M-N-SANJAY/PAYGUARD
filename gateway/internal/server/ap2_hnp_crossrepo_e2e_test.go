package server_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
)

func verifyES256JWT(t *testing.T, jwtToken string, jwk map[string]any) map[string]any {
	t.Helper()
	parts := strings.Split(jwtToken, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-part compact JWS, got %d parts", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		t.Fatalf("unmarshal JWT header: %v", err)
	}
	if hdr["alg"] != "ES256" {
		t.Fatalf("expected ES256 alg, got %v", hdr["alg"])
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	if err != nil {
		t.Fatalf("decode JWK x: %v", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
	if err != nil {
		t.Fatalf("decode JWK y: %v", err)
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		t.Fatalf("decode ES256 signature (len=%d): %v", len(sigBytes), err)
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatalf("ES256 PaymentReceipt JWT signature verification FAILED")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshal JWT payload: %v", err)
	}
	return payload
}

// TestAP2HumanNotPresentCrossRepoE2E verifies all 9 HNP autonomous scenarios against:
// - Real Google AP2 v0.2 open->closed delegation chains & MCP servers
// - Real localhost HTTP trigger_server.py boundary for merchant_agent_mcp.complete_checkout
// - Real PAYGUARD Go gateway (Ed25519 agent auth + WebAuthn consumer session)
// - Real Rust authorization worker (Rules 1-10) + Python AP2 verifier
// - Real isolated PostgreSQL cluster + MockProvider call-count assertions
func TestAP2HumanNotPresentCrossRepoE2E(t *testing.T) {
	ap2Root := `C:\dev\AP2`
	ap2Python := filepath.Join(ap2Root, `.venv`, `Scripts`, `python.exe`)
	if _, err := os.Stat(ap2Python); err != nil {
		t.Skipf("AP2 venv python not found at %s: %v", ap2Python, err)
	}

	env := newDurableEnv(t, server.SecurityConfig{}, true)
	driverScript := filepath.Join(env.root, "integration_tests", "run_ap2_hnp_e2e_driver.py")

	tmpDir := t.TempDir()
	ap2TempDB := filepath.Join(tmpDir, "ap2-hnp-temp-db")
	logsDir := filepath.Join(tmpDir, "logs")
	_ = os.MkdirAll(ap2TempDB, 0o700)
	_ = os.MkdirAll(logsDir, 0o700)

	agtPub, agtPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent Ed25519 key: %v", err)
	}
	agtPrivPath := filepath.Join(tmpDir, "agent_ed25519.seed")
	if err := os.WriteFile(agtPrivPath, []byte(hex.EncodeToString(agtPriv.Seed())), 0o600); err != nil {
		t.Fatalf("write agent key: %v", err)
	}

	baseEnv := map[string]string{
		"TEMP_DB_DIR":                             ap2TempDB,
		"LOGS_DIR":                                logsDir,
		"AP2_TOKEN_STORE_PATH":                    filepath.Join(ap2TempDB, "ap2_token_store.json"),
		"PAYGUARD_ENABLED":                        "true",
		"PAYGUARD_PYTHON_ROOT":                    filepath.Join(env.root, "python"),
		"PAYGUARD_GATEWAY_URL":                    env.ts.URL,
		"PAYGUARD_AGENT_ID":                       "AGT_AP2_HNP",
		"PAYGUARD_AGENT_KEY_ID":                   "ap2-hnp-ed25519-v1",
		"PAYGUARD_AGENT_ED25519_PRIVATE_KEY_PATH": agtPrivPath,
		"PAYGUARD_MISSION_ID":                     "MIS_AP2_HNP",
		"PAYGUARD_MISSION_VERSION":                "1",
		"PAYGUARD_USER_PUBLIC_JWK_PATH":           filepath.Join(ap2TempDB, "agent_provider_signing_key.pub"),
		"PAYGUARD_MERCHANT_PUBLIC_JWK_PATH":       filepath.Join(ap2TempDB, "merchant_signing_key.pub"),
		"PAYGUARD_AGENT_AP2_PUBLIC_JWK_PATH":      filepath.Join(ap2TempDB, "agent_signing_key.pub"),
		"PAYGUARD_FRONTEND_URL":                   "http://localhost:5173",
	}

	keys := runAP2Driver(t, ap2Python, driverScript, map[string]any{
		"action":   "export_keys",
		"ap2_root": ap2Root,
		"env":      baseEnv,
	})
	mppPublicJWK := keys["mpp_public_jwk"].(map[string]any)

	// Register Ed25519 agent WITH its AP2 EC P-256 confirmation public key (cnf.jwk).
	st, _, raw := env.doJSON(http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               "AGT_AP2_HNP",
		"display_name":           "Google AP2 Autonomous Agent",
		"requested_capabilities": []string{"payments:create"},
		"ap2_public_jwk":         keys["agent_public_jwk"],
		"ed25519_key_id":         "ap2-hnp-ed25519-v1",
		"ed25519_public_key":     hex.EncodeToString(agtPub),
		"require_ed25519":        true,
	})
	if st != http.StatusCreated {
		t.Fatalf("register HNP agent failed: %d %s", st, raw)
	}

	st, _, raw = env.doJSON(http.MethodPost, "/v1/merchants", testAdminToken, map[string]any{
		"merchant_id":         "merchant_1",
		"display_name":        "Demo Merchant",
		"canonical_domain":    "demo-merchant.example",
		"registered_payee_id": "merchant_1",
		"verification_status": "VERIFIED",
		"ap2_public_jwk":      keys["merchant_public_jwk"],
	})
	if st != http.StatusCreated {
		t.Fatalf("onboard HNP merchant failed: %d %s", st, raw)
	}

	_, aliceTok := env.createUserSession("ap2_hnp_alice")
	st, mView, raw := env.doJSON(http.MethodPost, "/v1/missions", aliceTok, map[string]any{
		"mission_id":                            "MIS_AP2_HNP",
		"agent_id":                              "AGT_AP2_HNP",
		"purpose":                               "Autonomous sneaker drop",
		"currency":                              "USD",
		"max_item_price_paise":                  15000, // $150 item cap in PAYGUARD
		"max_total_paise":                       50000, // $500 cumulative cap
		"max_qty_per_tx":                        2,
		"max_total_qty":                         10,
		"verified_merchants_only":               true,
		"first_time_merchant_requires_approval": false,
		"max_price_drift_bps":                   300, // 3% drift limit
		"expires_in_seconds":                    86400,
		"require_ap2_evidence":                  true,
		"require_seller_quote":                  false,
	})
	if st != http.StatusCreated {
		t.Fatalf("create HNP mission failed: %d %s", st, raw)
	}
	st, _, raw = env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_HNP/approve", aliceTok, map[string]any{
		"expected_version":    1,
		"expected_digest_hex": mView["current_digest_hex"],
	})
	if st != http.StatusOK {
		t.Fatalf("approve HNP mission failed: %d %s", st, raw)
	}
	env.grantCap("AGT_AP2_HNP", "MIS_AP2_HNP", 3600)

	syncClock := func() {
		if d := time.Since(env.now()); d > 0 {
			env.advanceTime(d)
		}
	}
	mint := func(opts map[string]any) map[string]any {
		syncClock()
		req := map[string]any{
			"action":         "mint_token",
			"ap2_root":       ap2Root,
			"env":            baseEnv,
			"amount_cents":   12000,
			"open_max_cents": 20000,
			"currency":       "USD",
		}
		for k, v := range opts {
			req[k] = v
		}
		return runAP2Driver(t, ap2Python, driverScript, req)
	}
	invokeMPP := func(tok map[string]any, updates map[string]any) map[string]any {
		syncClock()
		req := map[string]any{
			"action":             "invoke_mpp",
			"ap2_root":           ap2Root,
			"env":                baseEnv,
			"payment_token":      tok["payment_token"],
			"checkout_jwt_hash":  tok["checkout_jwt_hash"],
			"open_checkout_hash": tok["open_checkout_hash"],
		}
		if updates != nil {
			req["token_updates"] = updates
		}
		return runAP2Driver(t, ap2Python, driverScript, req)
	}
	assertProvider := func(st *testing.T, label string, wantAuth, wantCap int) {
		st.Helper()
		if env.prov.AuthorizeCalls() != wantAuth || env.prov.CaptureCalls() != wantCap {
			st.Fatalf("[%s] provider calls mismatch: want auth=%d cap=%d, got auth=%d cap=%d",
				label, wantAuth, wantCap, env.prov.AuthorizeCalls(), env.prov.CaptureCalls())
		}
	}
	fetchEvidence := func(st *testing.T, txID string) []byte {
		st.Helper()
		reqEv, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/payments/"+txID+"/evidence", nil)
		reqEv.Header.Set("Authorization", "Bearer "+aliceTok)
		evResp, err := http.DefaultClient.Do(reqEv)
		if err != nil {
			st.Fatalf("fetch VPEB for %s: %v", txID, err)
		}
		defer evResp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(evResp.Body)
		if evResp.StatusCode != http.StatusOK {
			st.Fatalf("expected 200 VPEB for %s, got %d %s", txID, evResp.StatusCode, buf.String())
		}
		return buf.Bytes()
	}

	var allowTokInfo map[string]any
	var allowTxID string
	var allowReceiptJWT string
	var askTxID string
	var askTokInfo map[string]any
	var mcpTxID string
	var secretTokens []string

	t.Run("01_ValidAutonomousPayment_AllowAndSignedReceipt", func(t *testing.T) {
		allowTokInfo = mint(map[string]any{"amount_cents": 12000, "open_max_cents": 20000})
		secretTokens = append(secretTokens, allowTokInfo["payment_token"].(string))
		rAllow := invokeMPP(allowTokInfo, nil)
		if rAllow["status"] != "success" || rAllow["payguard_decision"] != "ALLOW" || rAllow["ap2_verified"] != true || rAllow["receipt_signed"] != true {
			t.Fatalf("HNP ALLOW failed: %+v", rAllow)
		}
		allowTxID = rAllow["payguard_tx_id"].(string)
		allowReceiptJWT, _ = rAllow["payment_receipt"].(string)
		rcptPayload := verifyES256JWT(t, allowReceiptJWT, mppPublicJWK)
		if rcptPayload["status"] != "Success" {
			t.Fatalf("expected Success PaymentReceipt JWT payload, got %+v", rcptPayload)
		}
		cpReceipts := rAllow["cp_receipts"].([]any)
		if len(cpReceipts) != 1 || cpReceipts[0].(string) != allowReceiptJWT {
			t.Fatalf("expected signed PaymentReceipt JWT delivered to CP, got %+v", cpReceipts)
		}
		assertProvider(t, "HNP ALLOW", 1, 1)

		evBytes := fetchEvidence(t, allowTxID)
		rep, err := evidence.VerifyBundle(evBytes, nil)
		if err != nil || !rep.Valid {
			t.Fatalf("VPEB VerifyBundle failed: err=%v rep=%+v", err, rep)
		}
		evStr := string(evBytes)
		for _, must := range []string{"OPEN_CHECKOUT_MANDATE", "CLOSED_CHECKOUT_MANDATE", "OPEN_PAYMENT_MANDATE", "CLOSED_PAYMENT_MANDATE", "SIGNED_JWS", "AP2_RECEIPT_RECORDED", "RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION"} {
			if !strings.Contains(evStr, must) {
				t.Fatalf("VPEB missing %q", must)
			}
		}
	})

	t.Run("02_AudienceMismatch_Blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts map[string]any
		}{
			{"checkout_aud_mismatch", map[string]any{"checkout_aud": "evil-merchant.example"}},
			{"payment_aud_mismatch", map[string]any{"payment_aud": "evil-cp.example"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok := mint(tc.opts)
				res := invokeMPP(tok, nil)
				if res["error"] != "payguard_blocked" || res["provider_executed"] != false || res["ap2_verified"] != false {
					t.Fatalf("%s expected payguard_blocked with ap2_verified=false, got %+v", tc.name, res)
				}
				assertProvider(t, tc.name, 1, 1)
			})
		}
	})

	t.Run("03_NonceMismatch_Blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts map[string]any
		}{
			{"checkout_nonce_mismatch", map[string]any{"override_checkout_nonce": "wrong_chk_nonce"}},
			{"payment_nonce_mismatch", map[string]any{"override_payment_nonce": "wrong_pay_nonce"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok := mint(tc.opts)
				res := invokeMPP(tok, nil)
				if res["error"] != "payguard_blocked" || res["provider_executed"] != false || res["ap2_verified"] != false {
					t.Fatalf("%s expected payguard_blocked with ap2_verified=false, got %+v", tc.name, res)
				}
				assertProvider(t, tc.name, 1, 1)
			})
		}
	})

	t.Run("04_CheckoutAndTransactionBindingTampering_Blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts map[string]any
		}{
			{"checkout_hash_mismatch", map[string]any{"override_checkout_hash": "WRONG_HASH_0000000000000000000000"}},
			{"payment_reference_mismatch", map[string]any{"override_conditional_tx_id": "WRONG_REF_0000000000000000000000"}},
			{"payment_transaction_id_mismatch", map[string]any{"override_payment_tx_id": "WRONG_TX_ID_00000000000000000000"}},
			{"unlinked_open_checkout_mandate", map[string]any{"unlink_open_checkout": true}},
			{"payee_mismatch", map[string]any{"override_payee_id": "evil_payee_999"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok := mint(tc.opts)
				res := invokeMPP(tok, nil)
				if res["error"] != "payguard_blocked" || res["provider_executed"] != false {
					t.Fatalf("%s expected payguard_blocked with zero provider calls, got %+v", tc.name, res)
				}
				assertProvider(t, tc.name, 1, 1)
			})
		}
	})

	t.Run("05_SignatureKeyBindingAndPolicy_Blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts map[string]any
		}{
			{"tampered_checkout_jwt", map[string]any{"tamper_checkout_jwt": true}},
			{"tampered_mandate_signature", map[string]any{"tamper_mandate_sig": true}},
			{"wrong_agent_cnf_jwk", map[string]any{"use_wrong_agent_key": true, "amount_cents": 5000}},
			{"policy_limit_exceeded", map[string]any{"amount_cents": 18000, "open_max_cents": 25000}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok := mint(tc.opts)
				res := invokeMPP(tok, nil)
				if res["error"] != "payguard_blocked" || res["provider_executed"] != false {
					t.Fatalf("%s expected payguard_blocked with zero provider calls, got %+v", tc.name, res)
				}
				assertProvider(t, tc.name, 1, 1)
			})
		}
	})

	t.Run("06_MandateReplayAndSingleUseProtection", func(t *testing.T) {
		// Exact settled idempotent replay returns persisted ALLOW without executing provider again.
		rReplay := invokeMPP(allowTokInfo, nil)
		if rReplay["status"] != "success" || rReplay["payguard_decision"] != "ALLOW" || rReplay["is_idempotent_replay"] != true || rReplay["provider_executed"] != false {
			t.Fatalf("expected settled idempotent replay without provider execution, got %+v", rReplay)
		}
		assertProvider(t, "settled replay", 1, 1)

		// Attempted reuse of the consumed mandate under a NEW tx_id and idempotency_key must fail closed.
		rReuse := invokeMPP(allowTokInfo, map[string]any{
			"payguard_tx_id":           allowTxID + "_REUSE",
			"payguard_idempotency_key": "idem_reuse_" + allowTxID,
		})
		if rReuse["error"] != "payguard_blocked" || rReuse["provider_executed"] != false {
			t.Fatalf("expected reuse under new tx_id to be blocked, got %+v", rReuse)
		}
		reasonsJSON, _ := json.Marshal(rReuse["reason_codes"])
		if !strings.Contains(string(reasonsJSON), "AP2_MANDATE_ALREADY_CONSUMED") {
			t.Fatalf("expected AP2_MANDATE_ALREADY_CONSUMED, got reason_codes=%s", reasonsJSON)
		}
		assertProvider(t, "mandate reuse blocked", 1, 1)
	})

	t.Run("07_HNP_AskUser_ApproveResume_And_Cancel", func(t *testing.T) {
		// Price drift: quoted $100 -> checkout $120 (+20% drift > 3% limit) => ASK_USER.
		askTokInfo = mint(map[string]any{"amount_cents": 12000, "open_max_cents": 20000, "expected_total_minor": 10000})
		secretTokens = append(secretTokens, askTokInfo["payment_token"].(string))
		rAsk := invokeMPP(askTokInfo, nil)
		if rAsk["status"] != "approval_required" || rAsk["payguard_decision"] != "ASK_USER" || rAsk["provider_executed"] != false {
			t.Fatalf("expected HNP ASK_USER pause, got %+v", rAsk)
		}
		askTxID = rAsk["payguard_tx_id"].(string)
		assertProvider(t, "HNP ASK_USER pause", 1, 1)

		// Approve exact paused transaction via consumer WebAuthn session.
		st, apprView, raw := env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_HNP/approvals", aliceTok, map[string]any{
			"tx_id":              askTxID,
			"checkout_hash":      askTokInfo["checkout_jwt_hash"],
			"merchant_id":        "merchant_1",
			"payee_id":           "merchant_1",
			"amount_paise":       12000,
			"currency":           "USD",
			"expires_in_seconds": 300,
		})
		if st != http.StatusCreated {
			t.Fatalf("create HNP approval failed: %d %s", st, raw)
		}

		rResume := invokeMPP(askTokInfo, map[string]any{
			"payguard_tx_id":          askTxID,
			"payguard_resume_pending": true,
			"payguard_approval_token": apprView["approval_id"],
		})
		if rResume["status"] != "success" || rResume["payguard_decision"] != "ALLOW" || rResume["provider_executed"] != true || rResume["receipt_signed"] != true {
			t.Fatalf("expected HNP approved resume ALLOW + signed receipt, got %+v", rResume)
		}
		verifyES256JWT(t, rResume["payment_receipt"].(string), mppPublicJWK)
		assertProvider(t, "HNP approved resume", 2, 2)

		// Cancellation path: second paused HNP tx cancelled -> resume fails closed with zero provider calls.
		cancelTokInfo := mint(map[string]any{"amount_cents": 12000, "open_max_cents": 20000, "expected_total_minor": 10000})
		rCancelAsk := invokeMPP(cancelTokInfo, nil)
		if rCancelAsk["status"] != "approval_required" {
			t.Fatalf("expected HNP ASK_USER before cancel, got %+v", rCancelAsk)
		}
		cancelTxID := rCancelAsk["payguard_tx_id"].(string)
		st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/"+cancelTxID+"/cancel", aliceTok, map[string]any{"reason": "consumer declined"})
		if st != http.StatusOK {
			t.Fatalf("cancel HNP tx failed: %d %s", st, raw)
		}
		rCancelResume := invokeMPP(cancelTokInfo, map[string]any{
			"payguard_tx_id":          cancelTxID,
			"payguard_resume_pending": true,
		})
		if rCancelResume["error"] != "payguard_blocked" || rCancelResume["provider_executed"] != false {
			t.Fatalf("expected cancelled HNP resume to fail closed, got %+v", rCancelResume)
		}
		cancelReasons, _ := json.Marshal(rCancelResume["reason_codes"])
		if !strings.Contains(string(cancelReasons), "PAYMENT_CANCELLED_BY_USER") {
			t.Fatalf("expected PAYMENT_CANCELLED_BY_USER, got %s", cancelReasons)
		}
		assertProvider(t, "HNP cancel resume blocked", 2, 2)
	})

	t.Run("08_MerchantMCP_CompleteCheckout_To_MPP_TriggerHTTP", func(t *testing.T) {
		invokeHTTP := func(tok map[string]any) map[string]any {
			syncClock()
			return runAP2Driver(t, ap2Python, driverScript, map[string]any{
				"action":              "invoke_merchant_complete_checkout_http",
				"ap2_root":            ap2Root,
				"env":                 baseEnv,
				"payment_token":       tok["payment_token"],
				"checkout_mandate_id": tok["checkout_mandate_id"],
				"checkout_nonce":      tok["checkout_nonce"],
			})
		}

		// Valid $100 autonomous checkout through real complete_checkout -> HTTP POST /initiate-payment -> PAYGUARD.
		okTok := mint(map[string]any{"amount_cents": 10000, "open_max_cents": 20000, "used": false})
		secretTokens = append(secretTokens, okTok["payment_token"].(string))
		rOk := invokeHTTP(okTok)
		if rOk["ok"] != true {
			t.Fatalf("HTTP complete_checkout ALLOW failed: %+v", rOk)
		}
		okResult := rOk["result"].(map[string]any)
		if okResult["status"] != "success" || okResult["checkout_receipt"] == nil {
			t.Fatalf("expected success + checkout_receipt, got %+v", okResult)
		}
		if len(rOk["cp_receipts"].([]any)) != 1 {
			t.Fatalf("expected signed PaymentReceipt delivered to CP over HTTP flow, got %+v", rOk)
		}
		verifyES256JWT(t, rOk["cp_receipts"].([]any)[0].(string), mppPublicJWK)
		assertProvider(t, "HTTP complete_checkout ALLOW", 3, 3)

		// Capture tx_id via checkout_jwt_hash prefix (AP2_HNP_<hash[:24]>).
		chkHash := okTok["checkout_jwt_hash"].(string)
		if len(chkHash) > 24 {
			chkHash = chkHash[:24]
		}
		mcpTxID = "AP2_HNP_" + chkHash

		// Over-budget $180 checkout -> error propagated cleanly, zero checkout_receipt, zero provider calls.
		blockTok := mint(map[string]any{"amount_cents": 18000, "open_max_cents": 25000, "used": false})
		rBlk := invokeHTTP(blockTok)
		if rBlk["ok"] != false || !strings.Contains(rBlk["error"].(string), "payguard_blocked") {
			t.Fatalf("expected payguard_blocked propagated from trigger_server HTTP, got %+v", rBlk)
		}
		assertProvider(t, "HTTP complete_checkout BLOCK", 3, 3)

		// Price drift $120 vs $100 quoted -> approval_required with no fabricated checkout_receipt.
		askHttpTok := mint(map[string]any{"amount_cents": 12000, "open_max_cents": 20000, "expected_total_minor": 10000, "used": false})
		rAskHttp := invokeHTTP(askHttpTok)
		if rAskHttp["ok"] != true {
			t.Fatalf("HTTP complete_checkout ASK_USER failed unexpectedly: %+v", rAskHttp)
		}
		askRes := rAskHttp["result"].(map[string]any)
		if askRes["status"] != "approval_required" || askRes["checkout_receipt"] != nil {
			t.Fatalf("expected approval_required without checkout_receipt, got %+v", askRes)
		}
		assertProvider(t, "HTTP complete_checkout ASK_USER", 3, 3)
	})

	t.Run("09_PersistenceAcrossRestart_VPEB_And_SecretRedaction", func(t *testing.T) {
		env.restart(true)

		for _, txID := range []string{allowTxID, askTxID, mcpTxID} {
			st, attView, raw := env.doJSON(http.MethodGet, "/v1/payments/"+txID, aliceTok, nil)
			if st != http.StatusOK || attView["state"] != "SUCCEEDED" || attView["ap2_verified"] != true {
				t.Fatalf("expected persisted SUCCEEDED HNP tx %s post-restart, got %d %s", txID, st, raw)
			}
			evBytes := fetchEvidence(t, txID)
			rep, err := evidence.VerifyBundle(evBytes, nil)
			if err != nil || !rep.Valid {
				t.Fatalf("VPEB VerifyBundle failed post-restart for %s: err=%v rep=%+v", txID, err, rep)
			}
			evStr := string(evBytes)
			for _, tokSecret := range secretTokens {
				if strings.Contains(evStr, tokSecret) {
					t.Fatalf("SECRET LEAK: raw payment_token %q appeared in VPEB evidence for %s", tokSecret, txID)
				}
			}
		}
	})
}
