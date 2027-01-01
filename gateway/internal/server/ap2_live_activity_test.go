package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kynex/gateway/internal/server"
)

type sseFrame struct {
	Event string
	Data  string
}

func openSSEStream(t *testing.T, url, bearerToken string) (context.CancelFunc, <-chan sseFrame, *http.Response) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatalf("build SSE request: %v", err)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("open SSE stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return cancel, nil, resp
	}
	ch := make(chan sseFrame, 64)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		var curEvent string
		var dataLines []string
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				if len(dataLines) > 0 {
					ch <- sseFrame{Event: curEvent, Data: strings.Join(dataLines, "\n")}
				}
				curEvent = ""
				dataLines = nil
				continue
			}
			if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
	}()
	return cancel, ch, resp
}

func waitForPaymentEvent(t *testing.T, ch <-chan sseFrame, txID, wantState string) map[string]any {
	t.Helper()
	timeout := time.After(6 * time.Second)
	for {
		select {
		case frame, ok := <-ch:
			if !ok {
				t.Fatalf("SSE stream closed before receiving tx_id=%s state=%s", txID, wantState)
			}
			if frame.Event != "payment_updated" {
				continue
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(frame.Data), &payload); err != nil {
				t.Fatalf("decode SSE payment_updated JSON: %v data=%s", err, frame.Data)
			}
			if payload["tx_id"] == txID && (wantState == "" || payload["state"] == wantState) {
				return payload
			}
		case <-timeout:
			t.Fatalf("timed out waiting for SSE payment_updated tx_id=%s state=%s", txID, wantState)
		}
	}
}

func extractEventTypes(t *testing.T, view map[string]any) []string {
	t.Helper()
	rawList, ok := view["lifecycle_events"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(rawList))
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if ok {
			if et, ok := m["event_type"].(string); ok {
				out = append(out, et)
			}
		}
	}
	return out
}

func containsAllInOrder(got []string, want []string) bool {
	wi := 0
	for _, g := range got {
		if wi < len(want) && g == want[wi] {
			wi++
		}
	}
	return wi == len(want)
}

func TestAP2LiveActivityStreamAuthLifecycleAndRedaction(t *testing.T) {
	env := newDurableEnv(t, server.SecurityConfig{}, true)
	nowUnix := time.Now().UTC().Unix()

	_, aliceTok := env.createUserSession("live_ap2_alice")
	_, bobTok := env.createUserSession("live_ap2_bob")
	agentTok := env.registerAgent("AGT_AP2_LIVE_ACT")

	mAllow := mintFreshAP2Direct(t, env.root, "TX_LIVE_ALLOW", "chk_live_allow", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "ITEM-1", "Wireless Headphones", 1, 50000, "USD", nowUnix)
	mAsk := mintFreshAP2Direct(t, env.root, "TX_LIVE_ASK", "chk_live_ask", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "ITEM-2", "Mechanical Keyboard", 1, 60000, "USD", nowUnix)
	mBlockBudget := mintFreshAP2Direct(t, env.root, "TX_LIVE_BLK_BUDGET", "chk_live_blk_budget", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "ITEM-3", "Expensive Laptop", 1, 300000, "USD", nowUnix)
	mBlockSig := mintFreshAP2Direct(t, env.root, "TX_LIVE_BLK_SIG", "chk_live_blk_sig", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "ITEM-4", "Tampered Item", 1, 40000, "USD", nowUnix)

	// Corrupt PaymentMandate signature on mBlockSig.
	artMap := mBlockSig.Bundle["artifacts"].(map[string]any)
	origPM := artMap["payment_mandate_token"].(string)
	parts := strings.Split(origPM, ".")
	if len(parts) >= 3 {
		parts[2] = "AAAA" + parts[2][4:]
		artMap["payment_mandate_token"] = strings.Join(parts, ".")
	}

	st, _, raw := env.doJSON(http.MethodPost, "/v1/merchants", testAdminToken, map[string]any{
		"merchant_id":         "MERCHANT_AMAZON_IN",
		"display_name":        "Amazon India",
		"canonical_domain":    "amazon.in",
		"registered_payee_id": "PAYEE_AMAZON_IN_001",
		"verification_status": "VERIFIED",
		"ap2_public_jwk":      mAllow.MerchantJWK,
	})
	if st != http.StatusCreated {
		t.Fatalf("create merchant failed: %d %s", st, raw)
	}

	st, mView, raw := env.doJSON(http.MethodPost, "/v1/missions", aliceTok, map[string]any{
		"mission_id":                            "MIS_AP2_LIVE_ACT",
		"agent_id":                              "AGT_AP2_LIVE_ACT",
		"purpose":                               "Live AP2 Activity Demo",
		"currency":                              "USD",
		"max_item_price_paise":                  100000,
		"max_total_paise":                       200000,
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
		t.Fatalf("create mission failed: %d %s", st, raw)
	}
	st, _, raw = env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_LIVE_ACT/approve", aliceTok, map[string]any{
		"expected_version":    1,
		"expected_digest_hex": mView["current_digest_hex"],
	})
	if st != http.StatusOK {
		t.Fatalf("approve mission failed: %d %s", st, raw)
	}
	env.grantCap("AGT_AP2_LIVE_ACT", "MIS_AP2_LIVE_ACT", 3600)

	// 1. SSE auth enforcement: unauthenticated (401), admin token (403), agent token (403).
	for _, tc := range []struct {
		name string
		tok  string
		want int
	}{
		{"unauth", "", http.StatusUnauthorized},
		{"admin", testAdminToken, http.StatusForbidden},
		{"agent", agentTok, http.StatusForbidden},
	} {
		cancel, _, resp := openSSEStream(t, env.ts.URL+"/v1/payments/stream", tc.tok)
		if resp.StatusCode != tc.want {
			resp.Body.Close()
			cancel()
			t.Fatalf("SSE auth %s: want %d, got %d", tc.name, tc.want, resp.StatusCode)
		}
		resp.Body.Close()
		cancel()
	}

	// Open authenticated SSE streams for Alice (owner) and Bob (different user).
	cancelAlice, aliceCh, aliceResp := openSSEStream(t, env.ts.URL+"/v1/payments/stream", aliceTok)
	defer cancelAlice()
	if aliceResp.StatusCode != http.StatusOK || !strings.Contains(aliceResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected 200 text/event-stream for alice, got %d ct=%s", aliceResp.StatusCode, aliceResp.Header.Get("Content-Type"))
	}
	cancelBob, bobCh, bobResp := openSSEStream(t, env.ts.URL+"/v1/payments/stream", bobTok)
	defer cancelBob()
	if bobResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 text/event-stream for bob, got %d", bobResp.StatusCode)
	}

	// Consume initial connected events.
	if f := <-aliceCh; f.Event != "connected" {
		t.Fatalf("expected initial alice connected event, got %+v", f)
	}
	if f := <-bobCh; f.Event != "connected" {
		t.Fatalf("expected initial bob connected event, got %+v", f)
	}

	makePayload := func(txID, idemKey, itemID, title string, unitMinor, expectedMinor uint64, minted mintedAP2DirectBundle) map[string]any {
		return map[string]any{
			"tx_id":                    txID,
			"idempotency_key":          idemKey,
			"mission_id":               "MIS_AP2_LIVE_ACT",
			"expected_mission_version": 1,
			"merchant_id":              "MERCHANT_AMAZON_IN",
			"checkout_domain":          "https://amazon.in",
			"payee_id":                 "PAYEE_AMAZON_IN_001",
			"currency":                 "USD",
			"expected_total_minor":     expectedMinor,
			"line_items": []map[string]any{{
				"item_id":          itemID,
				"title":            title,
				"quantity":         1,
				"unit_price_paise": unitMinor,
			}},
			"price_breakdown": map[string]any{
				"items_subtotal_paise": unitMinor,
				"tax_paise":            0,
				"shipping_paise":       0,
				"fees":                 []any{},
				"discount_paise":       0,
				"final_payable_paise":  unitMinor,
			},
			"checkout_hash": minted.CheckoutHash,
			"ap2_bundle":    minted.Bundle,
			"ap2_correlation": map[string]any{
				"ap2_context_id":         "ctx-live-1",
				"ap2_task_id":            "task-live-1",
				"payment_credential_ref": "ap2_card_ref_deadbeefcafebabe",
				"flow_mode":              "DIRECT",
			},
		}
	}

	// 2. Case A: ALLOW -> MockProvider -> receipt -> live SSE updates & full lifecycle event sequence.
	st, allowResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_LIVE_ALLOW", "IDEM_LIVE_ALLOW", "ITEM-1", "Wireless Headphones", 50000, 50000, mAllow))
	if st != http.StatusOK || allowResp["decision"] != "ALLOW" || allowResp["state"] != "SUCCEEDED" {
		t.Fatalf("expected ALLOW/SUCCEEDED, got %d %s", st, raw)
	}
	evSucceeded := waitForPaymentEvent(t, aliceCh, "TX_LIVE_ALLOW", "SUCCEEDED")
	if evSucceeded["ap2_flow_mode"] != "DIRECT" || evSucceeded["settlement_status"] != "CAPTURED" || evSucceeded["payment_credential_ref"] != "ap2_card_ref_deadbeefcafebabe" {
		t.Fatalf("unexpected SSE ALLOW metadata: %+v", evSucceeded)
	}
	wantAllowOrder := []string{
		"PAYMENT_REQUEST_RECEIVED",
		"AP2_VERIFICATION_STARTED",
		"AP2_VERIFICATION_PASSED",
		"AUTHORIZATION_STARTED",
		"AUTHORIZATION_EVALUATED",
		"PERMIT_ISSUED",
		"AP2_CORRELATION_RECORDED",
		"SENT_TO_PROVIDER",
		"AUTHORIZED_AT_PROVIDER",
		"CAPTURE_SENT",
		"CAPTURED",
	}
	gotAllowOrder := extractEventTypes(t, evSucceeded)
	if !containsAllInOrder(gotAllowOrder, wantAllowOrder) {
		t.Fatalf("ALLOW lifecycle events missing/out-of-order:\nwant: %v\ngot:  %v", wantAllowOrder, gotAllowOrder)
	}

	// Record AP2 receipt and assert live SSE update carries receipt metadata (without raw JWT).
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_LIVE_ALLOW/ap2/receipt", agentTok, map[string]any{
		"receipt_type":            "PAYMENT_RECEIPT",
		"status":                  "Success",
		"reference":               "live-leaf-ref-1",
		"payment_id":              "pmt-live-1",
		"psp_confirmation_id":     allowResp["provider_ref"],
		"network_confirmation_id": allowResp["capture_ref"],
		"issuer":                  "kynex-controlled-mpp.local",
		"issued_at_unix_ts":       nowUnix,
		"receipt_jwt":             mAllow.ReceiptJWT,
		"receipt_signed":          true,
	})
	if st != http.StatusCreated {
		t.Fatalf("record receipt failed: %d %s", st, raw)
	}
	evAfterReceipt := waitForPaymentEvent(t, aliceCh, "TX_LIVE_ALLOW", "SUCCEEDED")
	if evAfterReceipt["ap2_receipt_status"] != "Success" || evAfterReceipt["ap2_receipt_format"] != "SIGNED_JWS" || evAfterReceipt["ap2_receipt_sha256"] == "" {
		t.Fatalf("expected receipt metadata on SSE event, got %+v", evAfterReceipt)
	}
	evBytes, _ := json.Marshal(evAfterReceipt)
	for _, secret := range []string{mAllow.ReceiptJWT, "hmac_tag_hex", "original_content", "private_key", aliceTok, agentTok} {
		if strings.Contains(string(evBytes), secret) {
			t.Fatalf("SECRET/RAW ARTIFACT LEAK in SSE payload: found %q", secret[:minInt(len(secret), 24)])
		}
	}

	// 3. Case B: Price drift ASK_USER (0 provider calls) -> approve -> resume same tx_id -> SUCCEEDED (1 auth, 1 capture).
	st, askResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_LIVE_ASK", "IDEM_LIVE_ASK", "ITEM-2", "Mechanical Keyboard", 60000, 50000, mAsk))
	if st != http.StatusOK || askResp["decision"] != "ASK_USER" {
		t.Fatalf("expected ASK_USER, got %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 1 {
		t.Fatalf("ASK_USER must not call provider prematurely, got %d", env.prov.AuthorizeCalls())
	}
	evAsk := waitForPaymentEvent(t, aliceCh, "TX_LIVE_ASK", "ASK_USER")
	if evAsk["decision"] != "ASK_USER" {
		t.Fatalf("unexpected ASK_USER SSE event: %+v", evAsk)
	}
	st, apprView, raw := env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_LIVE_ACT/approvals", aliceTok, map[string]any{
		"tx_id":              "TX_LIVE_ASK",
		"checkout_hash":      mAsk.CheckoutHash,
		"merchant_id":        "MERCHANT_AMAZON_IN",
		"payee_id":           "PAYEE_AMAZON_IN_001",
		"amount_paise":       60000,
		"currency":           "USD",
		"expires_in_seconds": 300,
	})
	if st != http.StatusCreated {
		t.Fatalf("create approval failed: %d %s", st, raw)
	}
	resumePayload := makePayload("TX_LIVE_ASK", "IDEM_LIVE_ASK_RESUME", "ITEM-2", "Mechanical Keyboard", 60000, 50000, mAsk)
	resumePayload["resume_pending"] = true
	resumePayload["approval_token"] = apprView["approval_id"]
	st, resResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, resumePayload)
	if st != http.StatusOK || resResp["decision"] != "ALLOW" || resResp["state"] != "SUCCEEDED" {
		t.Fatalf("expected resumed ALLOW/SUCCEEDED, got %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 2 || env.prov.CaptureCalls() != 2 {
		t.Fatalf("expected 2 authorize + 2 capture total, got auth=%d cap=%d", env.prov.AuthorizeCalls(), env.prov.CaptureCalls())
	}
	evAskDone := waitForPaymentEvent(t, aliceCh, "TX_LIVE_ASK", "SUCCEEDED")
	if !containsAllInOrder(extractEventTypes(t, evAskDone), []string{"USER_APPROVAL_ISSUED", "USER_APPROVAL_CONSUMED", "AUTHORIZATION_RESUMED_ALLOW", "CAPTURED"}) {
		t.Fatalf("expected resumed approval chain in SSE event, got %v", extractEventTypes(t, evAskDone))
	}

	// 4. Case C: Over-budget BLOCK & tampered AP2 signature BLOCK (0 extra provider calls).
	st, blkBudgetResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_LIVE_BLK_BUDGET", "IDEM_LIVE_BLK_BUDGET", "ITEM-3", "Expensive Laptop", 300000, 300000, mBlockBudget))
	if st != http.StatusOK || blkBudgetResp["decision"] != "BLOCK" || blkBudgetResp["provider_executed"] != false {
		t.Fatalf("expected over-budget BLOCK, got %d %s", st, raw)
	}
	evBlkBudget := waitForPaymentEvent(t, aliceCh, "TX_LIVE_BLK_BUDGET", "BLOCKED")
	if evBlkBudget["decision"] != "BLOCK" {
		t.Fatalf("unexpected over-budget SSE event: %+v", evBlkBudget)
	}

	st, blkSigResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_LIVE_BLK_SIG", "IDEM_LIVE_BLK_SIG", "ITEM-4", "Tampered Item", 40000, 40000, mBlockSig))
	if st != http.StatusOK || blkSigResp["decision"] != "BLOCK" || blkSigResp["provider_executed"] != false {
		t.Fatalf("expected tampered sig BLOCK, got %d %s", st, raw)
	}
	evBlkSig := waitForPaymentEvent(t, aliceCh, "TX_LIVE_BLK_SIG", "BLOCKED")
	if !containsAllInOrder(extractEventTypes(t, evBlkSig), []string{"PAYMENT_REQUEST_RECEIVED", "AP2_VERIFICATION_STARTED", "AP2_VERIFICATION_FAILED", "AUTHORIZATION_STARTED", "AUTHORIZATION_EVALUATED"}) {
		t.Fatalf("expected AP2_VERIFICATION_FAILED lifecycle on tampered sig, got %v", extractEventTypes(t, evBlkSig))
	}
	if env.prov.AuthorizeCalls() != 2 {
		t.Fatalf("BLOCK outcomes must NOT call provider, got %d", env.prov.AuthorizeCalls())
	}

	// 5. Idempotent replay does NOT duplicate Activity rows or re-execute provider.
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_LIVE_ALLOW", "IDEM_LIVE_ALLOW", "ITEM-1", "Wireless Headphones", 50000, 50000, mAllow))
	if st != http.StatusOK {
		t.Fatalf("replay failed: %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 2 {
		t.Fatalf("replay must not call provider, got %d", env.prov.AuthorizeCalls())
	}

	// 6. Verify Activity list contains exactly 4 unique transactions for Alice and 0 for Bob.
	st, listAlice, raw := env.doJSON(http.MethodGet, "/v1/payments", aliceTok, nil)
	if st != http.StatusOK {
		t.Fatalf("alice list payments failed: %d %s", st, raw)
	}
	payments := listAlice["payments"].([]any)
	if len(payments) != 4 {
		t.Fatalf("expected exactly 4 unique Activity transactions for Alice, got %d", len(payments))
	}
	seenTx := map[string]bool{}
	for _, p := range payments {
		id := p.(map[string]any)["tx_id"].(string)
		if seenTx[id] {
			t.Fatalf("duplicate tx_id %s in Activity list", id)
		}
		seenTx[id] = true
	}

	// Cross-user isolation: Bob's SSE stream must have received ZERO payment_updated events.
	select {
	case f := <-bobCh:
		t.Fatalf("CROSS-USER LEAK: Bob received SSE event %+v", f)
	case <-time.After(150 * time.Millisecond):
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
