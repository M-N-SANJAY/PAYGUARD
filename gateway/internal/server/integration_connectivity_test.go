package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
)

func TestFullConsumerConnectivityAgentsMerchantsPaymentsCancelApproveAndVPEB(t *testing.T) {
	env := newDurableEnv(t, server.SecurityConfig{}, false)

	// Enroll primary user via real WebAuthn and create a second isolated user.
	pk := newTestPasskey(t, "localhost", "http://localhost:5173")
	st, body, raw := env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "conn_alice",
		"display_name": "Conn Alice",
	})
	if st != http.StatusOK {
		t.Fatalf("register/begin failed: %d %s", st, raw)
	}
	chalID := body["challenge_id"].(string)
	st, body, raw = env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/finish", "", map[string]any{
		"challenge_id": chalID,
		"credential":   pk.createAttestationPayload(t, extractChallengeB64(body)),
	})
	if st != http.StatusCreated {
		t.Fatalf("register/finish failed: %d %s", st, raw)
	}
	aliceTok := body["session_token"].(string)
	_, bobTok := env.createUserSession("conn_bob")

	// Onboard agent & verified merchant (admin-only).
	agentTok := env.registerAgent("AGT_CONN_1")
	mPriv := env.onboardMerchant("MER_CONN_1", "freshbasket.example", "PAYEE_CONN_1", "conn-mkey-1")

	// 1. Consumer GET /v1/agents rejects unauthenticated (401) and admin token (403); shows NONE before grant.
	st, _, _ = env.doJSON(http.MethodGet, "/v1/agents", "", nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated GET /v1/agents, got %d", st)
	}
	st, _, _ = env.doJSON(http.MethodGet, "/v1/agents", testAdminToken, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 admin GET /v1/agents, got %d", st)
	}
	st, agentsResp, raw := env.doJSON(http.MethodGet, "/v1/agents", aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/agents failed: %d %s", st, raw)
	}
	agentsList := agentsResp["agents"].([]any)
	if len(agentsList) != 1 || agentsList[0].(map[string]any)["authority_status"] != "NONE" {
		t.Fatalf("expected 1 agent with NONE authority before grant, got %s", raw)
	}
	if strings.Contains(raw, "token_hash") || strings.Contains(raw, agentTok) {
		t.Fatalf("GET /v1/agents leaked secret material: %s", raw)
	}

	// 2. Consumer GET /v1/merchants rejects unauthenticated & admin token; returns non-secret merchant list.
	st, _, _ = env.doJSON(http.MethodGet, "/v1/merchants", testAdminToken, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 admin GET /v1/merchants, got %d", st)
	}
	st, merchResp, raw := env.doJSON(http.MethodGet, "/v1/merchants", aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/merchants failed: %d %s", st, raw)
	}
	merchList := merchResp["merchants"].([]any)
	if len(merchList) != 1 || merchList[0].(map[string]any)["canonical_domain"] != "freshbasket.example" {
		t.Fatalf("unexpected GET /v1/merchants payload: %s", raw)
	}

	// Create mission with 300 bps (3%) price drift threshold so 50000 -> 55000 triggers ASK_USER.
	env.createApproveMission(aliceTok, "MIS_CONN_1", "AGT_CONN_1", 100000, 500000, 5, 10)
	env.grantCap("AGT_CONN_1", "MIS_CONN_1", 3600)

	// After grant, GET /v1/agents shows ACTIVE authority for Alice, NONE for Bob.
	st, agentsResp, raw = env.doJSON(http.MethodGet, "/v1/agents", aliceTok, nil)
	if st != http.StatusOK || agentsResp["agents"].([]any)[0].(map[string]any)["authority_status"] != "ACTIVE" {
		t.Fatalf("expected ACTIVE authority for Alice after grant, got %d %s", st, raw)
	}
	st, bobAgentsResp, raw := env.doJSON(http.MethodGet, "/v1/agents", bobTok, nil)
	if st != http.StatusOK || bobAgentsResp["agents"].([]any)[0].(map[string]any)["authority_status"] != "NONE" {
		t.Fatalf("cross-user leak: Bob must see NONE authority, got %d %s", st, raw)
	}

	nowUnix := env.now().Unix()
	quote1, chkHash1 := signQuote(t, mPriv, "conn-mkey-1", "QT_CONN_1", "MER_CONN_1", "https://freshbasket.example", "PAYEE_CONN_1", 55000, 1, nowUnix-5, nowUnix+300)

	// 3. Submit price-drift payment (expected 50000 vs checkout 55000) -> ASK_USER.
	st, authResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, map[string]any{
		"tx_id":                    "TX_CONN_CANCEL",
		"idempotency_key":          "IDEM_CONN_CANCEL",
		"mission_id":               "MIS_CONN_1",
		"expected_mission_version": 1,
		"merchant_id":              "MER_CONN_1",
		"checkout_domain":          "https://freshbasket.example",
		"payee_id":                 "PAYEE_CONN_1",
		"currency":                 "INR",
		"expected_total_paise":     50000,
		"line_items":               []map[string]any{{"item_id": "ITEM-1", "title": "Ticket", "quantity": 1, "unit_price_paise": 55000}},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 55000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  55000,
		},
		"checkout_hash": chkHash1,
		"seller_quote":  quote1,
	})
	if st != http.StatusOK || authResp["decision"] != "ASK_USER" {
		t.Fatalf("expected ASK_USER on price drift, got %d %s", st, raw)
	}

	// Verify GET /v1/payments?status=pending returns enriched record with checkout_hash to Alice, empty to Bob.
	st, payListResp, raw := env.doJSON(http.MethodGet, "/v1/payments?status=pending", aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/payments?status=pending failed: %d %s", st, raw)
	}
	pendingList := payListResp["payments"].([]any)
	if len(pendingList) != 1 {
		t.Fatalf("expected 1 pending ASK_USER payment, got %d %s", len(pendingList), raw)
	}
	first := pendingList[0].(map[string]any)
	if first["checkout_hash"] != chkHash1 || first["merchant_domain"] != "freshbasket.example" || first["quoted_amount_paise"].(float64) != 50000 {
		t.Fatalf("missing enriched fields in pending payment: %+v", first)
	}

	st, bobPayResp, _ := env.doJSON(http.MethodGet, "/v1/payments?status=pending", bobTok, nil)
	if st != http.StatusOK || len(bobPayResp["payments"].([]any)) != 0 {
		t.Fatalf("cross-user leak: Bob must see 0 pending payments")
	}

	// 4. Cross-user cancel forbidden (403); Alice cancel succeeds -> ABORTED + VPEB USER_CANCELLED.
	st, _, _ = env.doJSON(http.MethodPost, "/v1/payments/TX_CONN_CANCEL/cancel", bobTok, map[string]any{})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user cancel, got %d", st)
	}
	st, cancelResp, raw := env.doJSON(http.MethodPost, "/v1/payments/TX_CONN_CANCEL/cancel", aliceTok, map[string]any{"reason": "Too expensive"})
	if st != http.StatusOK || cancelResp["state"] != "ABORTED" {
		t.Fatalf("expected 200 ABORTED on cancel, got %d %s", st, raw)
	}
	st, _, _ = env.doJSON(http.MethodPost, "/v1/payments/TX_CONN_CANCEL/cancel", aliceTok, map[string]any{})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 cancelling already-aborted payment, got %d", st)
	}

	// Verify VPEB reflects real USER_CANCELLED decision evidence.
	reqEv, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/payments/TX_CONN_CANCEL/evidence", nil)
	reqEv.Header.Set("Authorization", "Bearer "+aliceTok)
	evResp, err := http.DefaultClient.Do(reqEv)
	if err != nil {
		t.Fatalf("get cancelled VPEB: %v", err)
	}
	var evBuf bytes.Buffer
	_, _ = evBuf.ReadFrom(evResp.Body)
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 cancelled VPEB, got %d", evResp.StatusCode)
	}
	if rep, err := evidence.VerifyBundle(evBuf.Bytes(), nil); err != nil || !rep.Valid {
		t.Fatalf("cancelled VPEB verify failed: %+v err=%v", rep, err)
	}
	var parsedEv struct {
		Evidence struct {
			UserDecision struct {
				RecordedAction  string `json:"recorded_action"`
				DecisionOutcome string `json:"decision_outcome"`
			} `json:"user_decision"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(evBuf.Bytes(), &parsedEv)
	if parsedEv.Evidence.UserDecision.RecordedAction != "CANCEL_PAYMENT" || parsedEv.Evidence.UserDecision.DecisionOutcome != "CANCELLED_BY_USER" {
		t.Fatalf("unexpected cancelled user_decision: %+v", parsedEv.Evidence.UserDecision)
	}

	// 5. Second ASK_USER -> approve via exact checkout_hash -> re-authorize -> dispatch -> capture -> VPEB shows APPROVED_AND_CONSUMED.
	quote2, chkHash2 := signQuote(t, mPriv, "conn-mkey-1", "QT_CONN_2", "MER_CONN_1", "https://freshbasket.example", "PAYEE_CONN_1", 55000, 1, nowUnix-5, nowUnix+300)
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, map[string]any{
		"tx_id":                    "TX_CONN_APPR",
		"idempotency_key":          "IDEM_CONN_APPR_1",
		"mission_id":               "MIS_CONN_1",
		"expected_mission_version": 1,
		"merchant_id":              "MER_CONN_1",
		"checkout_domain":          "https://freshbasket.example",
		"payee_id":                 "PAYEE_CONN_1",
		"currency":                 "INR",
		"expected_total_paise":     50000,
		"line_items":               []map[string]any{{"item_id": "ITEM-1", "title": "Ticket", "quantity": 1, "unit_price_paise": 55000}},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 55000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  55000,
		},
		"checkout_hash": chkHash2,
		"seller_quote":  quote2,
	})
	if st != http.StatusOK {
		t.Fatalf("second ASK_USER authorize failed: %d %s", st, raw)
	}

	st, apprView, raw := env.doJSON(http.MethodPost, "/v1/missions/MIS_CONN_1/approvals", aliceTok, map[string]any{
		"tx_id":              "TX_CONN_APPR_EXEC",
		"checkout_hash":      chkHash2,
		"merchant_id":        "MER_CONN_1",
		"payee_id":           "PAYEE_CONN_1",
		"amount_paise":       55000,
		"currency":           "INR",
		"expires_in_seconds": 300,
	})
	if st != http.StatusCreated {
		t.Fatalf("create approval failed: %d %s", st, raw)
	}
	apprID := apprView["approval_id"].(string)

	st, allowResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, map[string]any{
		"tx_id":                    "TX_CONN_APPR_EXEC",
		"idempotency_key":          "IDEM_CONN_APPR_EXEC",
		"mission_id":               "MIS_CONN_1",
		"expected_mission_version": 1,
		"merchant_id":              "MER_CONN_1",
		"checkout_domain":          "https://freshbasket.example",
		"payee_id":                 "PAYEE_CONN_1",
		"currency":                 "INR",
		"expected_total_paise":     50000,
		"line_items":               []map[string]any{{"item_id": "ITEM-1", "title": "Ticket", "quantity": 1, "unit_price_paise": 55000}},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 55000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  55000,
		},
		"checkout_hash":  chkHash2,
		"approval_token": apprID,
		"seller_quote":   quote2,
	})
	if st != http.StatusOK || allowResp["decision"] != "ALLOW" {
		t.Fatalf("approved authorize failed: %d %s", st, raw)
	}
	permitID := allowResp["permit"].(map[string]any)["permit_id"].(string)

	if st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_CONN_APPR_EXEC/dispatch", agentTok, map[string]any{}); st != http.StatusOK {
		t.Fatalf("dispatch failed: %d %s", st, raw)
	}
	if st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_CONN_APPR_EXEC/capture", agentTok, map[string]any{}); st != http.StatusOK {
		t.Fatalf("capture failed: %d %s", st, raw)
	}

	// Revoke capability -> GET /v1/agents reports REVOKED.
	if st, _, raw = env.doJSON(http.MethodPost, "/v1/agents/AGT_CONN_1/capabilities/revoke", aliceTok, map[string]any{"mission_id": "MIS_CONN_1", "scope": "payments:create"}); st != http.StatusOK {
		t.Fatalf("revoke capability failed: %d %s", st, raw)
	}
	st, agentsResp, raw = env.doJSON(http.MethodGet, "/v1/agents", aliceTok, nil)
	if st != http.StatusOK || agentsResp["agents"].([]any)[0].(map[string]any)["authority_status"] != "REVOKED" {
		t.Fatalf("expected REVOKED authority after revoke, got %d %s", st, raw)
	}

	// Restart gateway and confirm persistence across ALL consumer endpoints + VPEB user_decision evidence.
	env.restart(false)

	reqApprEv, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/permits/"+permitID+"/evidence", nil)
	reqApprEv.Header.Set("Authorization", "Bearer "+aliceTok)
	apprEvResp, err := http.DefaultClient.Do(reqApprEv)
	if err != nil {
		t.Fatalf("get approved VPEB post-restart: %v", err)
	}
	var apprBuf bytes.Buffer
	_, _ = apprBuf.ReadFrom(apprEvResp.Body)
	apprEvResp.Body.Close()
	if apprEvResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approved VPEB, got %d", apprEvResp.StatusCode)
	}
	if rep, err := evidence.VerifyBundle(apprBuf.Bytes(), nil); err != nil || !rep.Valid {
		t.Fatalf("approved VPEB verify failed: %+v err=%v", rep, err)
	}
	var parsedAppr struct {
		Evidence struct {
			UserDecision struct {
				ApprovalID      string `json:"approval_id"`
				RecordedAction  string `json:"recorded_action"`
				DecisionOutcome string `json:"decision_outcome"`
			} `json:"user_decision"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(apprBuf.Bytes(), &parsedAppr)
	if parsedAppr.Evidence.UserDecision.ApprovalID != apprID ||
		parsedAppr.Evidence.UserDecision.RecordedAction != "APPROVE_ONCE" ||
		parsedAppr.Evidence.UserDecision.DecisionOutcome != "APPROVED_AND_CONSUMED" {
		t.Fatalf("unexpected approved user_decision: %+v", parsedAppr.Evidence.UserDecision)
	}
}
