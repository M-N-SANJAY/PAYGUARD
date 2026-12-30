package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
)

func sha256B64URL(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type mintedAP2DirectBundle struct {
	Bundle       map[string]any `json:"bundle"`
	MerchantJWK  map[string]any `json:"merchant_jwk"`
	CheckoutHash string         `json:"checkout_hash"`
	ReceiptJWT   string         `json:"receipt_jwt"`
}

// mintFreshAP2Direct mints genuine live-clock-valid AP2 v0.2 DIRECT mandates using the official ap2.sdk.
func mintFreshAP2Direct(t *testing.T, root, txID, checkoutID, merchantID, payeeID, merchantName, website, itemID, title string, qty, unitPriceMinor int, currency string, nowUnix int64) mintedAP2DirectBundle {
	t.Helper()
	pyBin := filepath.Join(root, ".venv", "Scripts", "python.exe")
	script := `
import json, sys, time
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto.jwk import JWK
from ap2.sdk.mandate import MandateClient
from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.checkout import Checkout, Status
from ap2.sdk.generated.types.item import Item
from ap2.sdk.generated.types.line_item import LineItem
from ap2.sdk.generated.types.link import Link
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.generated.types.total import Total
from ap2.sdk.jwt_helper import create_jwt
from ap2.sdk.receipt_wrapper import ReceiptClient
from ap2.sdk.utils import compute_sha256_b64url

args = json.loads(sys.stdin.read())
now = int(args["now"])

def det_jwk(label, kid):
    import hashlib
    seed = int.from_bytes(hashlib.sha256(("PG_GO_TEST:" + label).encode()).digest(), "big")
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    priv = ec.derive_private_key((seed % (order - 1)) + 1, ec.SECP256R1())
    d = json.loads(JWK.from_pyca(priv).export())
    d["kid"] = kid
    return JWK.from_json(json.dumps(d))

user_key = det_jwk("user", "user-key-1")
merchant_key = det_jwk("merchant:" + args["merchant_id"], "merchant-key-1")
receipt_key = det_jwk("receipt", "receipt-key-1")

subtotal = args["qty"] * args["unit_price_minor"]
merchant = Merchant(id=args["merchant_id"], name=args["merchant_name"], website=args["website"])
checkout = Checkout(
    id=args["checkout_id"],
    merchant=merchant,
    line_items=[LineItem(
        id="li_1",
        item=Item(id=args["item_id"], title=args["title"], price=args["unit_price_minor"]),
        quantity=args["qty"],
        totals=[Total(type="subtotal", amount=subtotal), Total(type="total", amount=subtotal)],
    )],
    status=Status.ready_for_complete,
    currency=args["currency"],
    totals=[Total(type="subtotal", amount=subtotal), Total(type="total", amount=subtotal)],
    links=[Link(type="privacy_policy", url=args["website"] + "/privacy")],
)
checkout_jwt = create_jwt(
    header={"alg": "ES256", "typ": "JWT", "kid": "merchant-key-1"},
    payload=checkout.model_dump(mode="json", exclude_none=True),
    private_key=merchant_key,
)
chk_hash = compute_sha256_b64url(checkout_jwt)
client = MandateClient()
chk_tok = client.create(
    payloads=[CheckoutMandate(checkout_jwt=checkout_jwt, checkout_hash=chk_hash, iat=now - 5, exp=now + 3600)],
    issuer_key=user_key,
)
payee = Merchant(id=args["payee_id"], name=args["merchant_name"], website=args["website"])
pay_model = PaymentMandate(
    transaction_id=chk_hash,
    payee=payee,
    payment_amount=Amount(amount=subtotal, currency=args["currency"]),
    payment_instrument=PaymentInstrument(id="card_stub", type="card", description="Card ****4242"),
    iat=now - 5,
    exp=now + 3600,
)
pay_tok = client.create(payloads=[pay_model], issuer_key=user_key)
leaf_ref = compute_sha256_b64url(client.get_closed_mandate_jwt(pay_tok))
receipt_model = ReceiptClient().create_payment_receipt(pay_model, reference=leaf_ref)
receipt_jwt = create_jwt(
    header={"alg": "ES256", "typ": "JWT", "kid": "receipt-key-1"},
    payload=receipt_model.model_dump(),
    private_key=receipt_key,
)
bundle = {
    "contract_version": "payguard.ap2.v1",
    "request_id": "req-" + args["tx_id"],
    "tx_id": args["tx_id"],
    "evaluation_unix_ts": 0,
    "flow_mode": "DIRECT",
    "expected_audience_checkout": None,
    "expected_nonce_checkout": None,
    "expected_audience_payment": None,
    "expected_nonce_payment": None,
    "trusted_keys": {
        "user_issuer_public_jwk": json.loads(user_key.export_public()),
        "expected_agent_public_jwk": None,
        "merchant_public_jwk": json.loads(merchant_key.export_public()),
        "receipt_issuer_public_jwk": json.loads(receipt_key.export_public()),
    },
    "artifacts": {
        "checkout_mandate_token": chk_tok,
        "payment_mandate_token": pay_tok,
        "checkout_jwt": checkout_jwt,
        "receipt_jwt": None,
        "is_payment_receipt": True,
    },
}
print(json.dumps({
    "bundle": bundle,
    "merchant_jwk": json.loads(merchant_key.export_public()),
    "checkout_hash": chk_hash,
    "receipt_jwt": receipt_jwt,
}))
`
	inBytes, _ := json.Marshal(map[string]any{
		"tx_id":            txID,
		"checkout_id":      checkoutID,
		"merchant_id":      merchantID,
		"payee_id":         payeeID,
		"merchant_name":    merchantName,
		"website":          website,
		"item_id":          itemID,
		"title":            title,
		"qty":              qty,
		"unit_price_minor": unitPriceMinor,
		"currency":         currency,
		"now":              nowUnix,
	})
	cmd := exec.Command(pyBin, "-c", script)
	cmd.Stdin = bytes.NewReader(inBytes)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("mintFreshAP2Direct failed: %v stderr=%s", err, errBuf.String())
	}
	var res mintedAP2DirectBundle
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode minted AP2 bundle: %v out=%s", err, out.String())
	}
	return res
}

func TestAP2ExecuteEndpointLifecycleApprovalCancelReceiptAndRestart(t *testing.T) {
	env := newDurableEnv(t, server.SecurityConfig{}, true)
	nowUnix := time.Now().UTC().Unix()

	_, aliceTok := env.createUserSession("ap2_alice")
	agentTok := env.registerAgent("AGT_AP2_GW_1")

	m1 := mintFreshAP2Direct(t, env.root, "TX_AP2_ALLOW_1", "chk_allow_1", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "TKT-CONCERT-STD", "Concert Ticket Standard", 2, 50000, "INR", nowUnix)
	m2 := mintFreshAP2Direct(t, env.root, "TX_AP2_ASK_1", "chk_ask_1", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "TKT-CONCERT-STD", "Concert Ticket Standard", 2, 50000, "INR", nowUnix)
	m3 := mintFreshAP2Direct(t, env.root, "TX_AP2_CANCEL_1", "chk_cancel_1", "MERCHANT_AMAZON_IN", "PAYEE_AMAZON_IN_001", "Amazon India", "https://amazon.in", "TKT-CONCERT-STD", "Concert Ticket Standard", 2, 50000, "INR", nowUnix)

	// Onboard trusted merchant with AP2 EC P-256 public JWK (admin-only).
	st, _, raw := env.doJSON(http.MethodPost, "/v1/merchants", testAdminToken, map[string]any{
		"merchant_id":         "MERCHANT_AMAZON_IN",
		"display_name":        "Amazon India",
		"canonical_domain":    "amazon.in",
		"registered_payee_id": "PAYEE_AMAZON_IN_001",
		"verification_status": "VERIFIED",
		"ap2_public_jwk":      m1.MerchantJWK,
	})
	if st != http.StatusCreated {
		t.Fatalf("onboard AP2 merchant failed: %d %s", st, raw)
	}

	// Create and approve mission requiring AP2 evidence with 300 bps drift limit.
	st, mView, raw := env.doJSON(http.MethodPost, "/v1/missions", aliceTok, map[string]any{
		"mission_id":                            "MIS_AP2_GW_1",
		"agent_id":                              "AGT_AP2_GW_1",
		"purpose":                               "AP2 concert tickets",
		"currency":                              "INR",
		"max_item_price_paise":                  100000,
		"max_total_paise":                       500000,
		"max_qty_per_tx":                        5,
		"max_total_qty":                         20,
		"verified_merchants_only":               true,
		"first_time_merchant_requires_approval": false,
		"max_price_drift_bps":                   300,
		"expires_in_seconds":                    86400,
		"require_ap2_evidence":                  true,
		"require_seller_quote":                  false,
	})
	if st != http.StatusCreated {
		t.Fatalf("create AP2 mission failed: %d %s", st, raw)
	}
	st, _, raw = env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_GW_1/approve", aliceTok, map[string]any{
		"expected_version":    1,
		"expected_digest_hex": mView["current_digest_hex"],
	})
	if st != http.StatusOK {
		t.Fatalf("approve AP2 mission failed: %d %s", st, raw)
	}
	env.grantCap("AGT_AP2_GW_1", "MIS_AP2_GW_1", 3600)

	makePayload := func(txID, idemKey string, expectedTotal uint64, minted mintedAP2DirectBundle) map[string]any {
		return map[string]any{
			"tx_id":                    txID,
			"idempotency_key":          idemKey,
			"mission_id":               "MIS_AP2_GW_1",
			"expected_mission_version": 1,
			"merchant_id":              "MERCHANT_AMAZON_IN",
			"checkout_domain":          "https://amazon.in",
			"payee_id":                 "PAYEE_AMAZON_IN_001",
			"currency":                 "INR",
			"expected_total_minor":     expectedTotal,
			"line_items": []map[string]any{{
				"item_id":          "TKT-CONCERT-STD",
				"title":            "Concert Ticket Standard",
				"quantity":         2,
				"unit_price_paise": 50000,
			}},
			"price_breakdown": map[string]any{
				"items_subtotal_paise": 100000,
				"tax_paise":            0,
				"shipping_paise":       0,
				"fees":                 []any{},
				"discount_paise":       0,
				"final_payable_paise":  100000,
			},
			"checkout_hash": minted.CheckoutHash,
			"ap2_bundle":    minted.Bundle,
			"ap2_correlation": map[string]any{
				"ap2_context_id":         "ctx-ap2-test-1",
				"ap2_task_id":            "task-ap2-test-1",
				"payment_credential_ref": "ap2_card_ref_0123456789abcdef",
				"flow_mode":              "DIRECT",
			},
		}
	}

	// 1. Unauthenticated request rejected (401); zero provider calls.
	st, _, _ = env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", "", makePayload("TX_AP2_UNAUTH", "IDEM_UNAUTH", 100000, m1))
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", st)
	}
	if env.prov.TotalCalls() != 0 {
		t.Fatalf("expected 0 provider calls on unauthenticated request, got %d", env.prov.TotalCalls())
	}

	// 2. Missing ap2_bundle rejected (400).
	missingBundle := makePayload("TX_AP2_NOBUNDLE", "IDEM_NOBUNDLE", 100000, m1)
	missingBundle["ap2_bundle"] = nil
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, missingBundle)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing ap2_bundle, got %d %s", st, raw)
	}

	// 3. Valid AP2 DIRECT ALLOW -> executes provider authorize + capture once.
	st, allowResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_AP2_ALLOW_1", "IDEM_AP2_ALLOW_1", 100000, m1))
	if st != http.StatusOK || allowResp["decision"] != "ALLOW" || allowResp["state"] != "SUCCEEDED" {
		t.Fatalf("expected ALLOW/SUCCEEDED, got %d %s", st, raw)
	}
	if allowResp["ap2_verified"] != true || allowResp["provider_executed"] != true {
		t.Fatalf("expected ap2_verified=true and provider_executed=true, got %s", raw)
	}
	if env.prov.AuthorizeCalls() != 1 || env.prov.CaptureCalls() != 1 {
		t.Fatalf("expected exactly 1 authorize + 1 capture call, got auth=%d cap=%d", env.prov.AuthorizeCalls(), env.prov.CaptureCalls())
	}

	// 4. Honest receipt signature enforcement + valid receipt recording.
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_AP2_ALLOW_1/ap2/receipt", agentTok, map[string]any{
		"receipt_type":   "PAYMENT_RECEIPT",
		"status":         "Success",
		"reference":      "fake-ref",
		"payment_id":     "pmt-1",
		"receipt_signed": true,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for dishonest receipt_signed=true, got %d %s", st, raw)
	}
	st, recResp, raw := env.doJSON(http.MethodPost, "/v1/payments/TX_AP2_ALLOW_1/ap2/receipt", agentTok, map[string]any{
		"receipt_type":            "PAYMENT_RECEIPT",
		"status":                  "Success",
		"reference":               "verified-closed-leaf-ref",
		"payment_id":              "pmt-1",
		"psp_confirmation_id":     allowResp["provider_ref"],
		"network_confirmation_id": allowResp["capture_ref"],
		"issuer":                  "payguard-controlled-mpp.local",
		"issued_at_unix_ts":       nowUnix,
		"receipt_jwt":             m1.ReceiptJWT,
		"receipt_signed":          true,
	})
	if st != http.StatusCreated || recResp["receipt_format"] != "SIGNED_JWS" {
		t.Fatalf("expected 201 SIGNED_JWS receipt record, got %d %s", st, raw)
	}

	// 5. Idempotent replay -> zero additional provider calls.
	st, replayResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_AP2_ALLOW_1", "IDEM_AP2_ALLOW_1", 100000, m1))
	if st != http.StatusOK || replayResp["is_idempotent_replay"] != true || replayResp["provider_executed"] != false {
		t.Fatalf("expected idempotent replay without provider execution, got %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 1 || env.prov.CaptureCalls() != 1 {
		t.Fatalf("replay must NOT re-execute provider, got auth=%d cap=%d", env.prov.AuthorizeCalls(), env.prov.CaptureCalls())
	}

	// 6. Price drift on fresh mandate m2 -> ASK_USER with zero provider calls.
	st, askResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_AP2_ASK_1", "IDEM_AP2_ASK_1", 90000, m2))
	if st != http.StatusOK || askResp["decision"] != "ASK_USER" || askResp["state"] != "ASK_USER" || askResp["provider_executed"] != false {
		t.Fatalf("expected ASK_USER without provider execution, got %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 1 {
		t.Fatalf("ASK_USER must NOT call provider, got %d", env.prov.AuthorizeCalls())
	}

	// 7. User approves exact paused tx -> safe same-tx_id resume succeeds and executes provider ONCE!
	st, apprView, raw := env.doJSON(http.MethodPost, "/v1/missions/MIS_AP2_GW_1/approvals", aliceTok, map[string]any{
		"tx_id":              "TX_AP2_ASK_1",
		"checkout_hash":      m2.CheckoutHash,
		"merchant_id":        "MERCHANT_AMAZON_IN",
		"payee_id":           "PAYEE_AMAZON_IN_001",
		"amount_paise":       100000,
		"currency":           "INR",
		"expires_in_seconds": 300,
	})
	if st != http.StatusCreated {
		t.Fatalf("create approval failed: %d %s", st, raw)
	}
	resumePayload := makePayload("TX_AP2_ASK_1", "IDEM_AP2_ASK_1_RESUME", 90000, m2)
	resumePayload["resume_pending"] = true
	resumePayload["approval_token"] = apprView["approval_id"]
	st, resumeResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, resumePayload)
	if st != http.StatusOK || resumeResp["decision"] != "ALLOW" || resumeResp["state"] != "SUCCEEDED" || resumeResp["provider_executed"] != true {
		t.Fatalf("expected resumed ALLOW/SUCCEEDED, got %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 2 || env.prov.CaptureCalls() != 2 {
		t.Fatalf("expected exactly 2 authorize + 2 capture calls after approved resume, got auth=%d cap=%d", env.prov.AuthorizeCalls(), env.prov.CaptureCalls())
	}

	// Replay after resume must NOT execute provider again.
	st, replayResumeResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, resumePayload)
	if st != http.StatusOK || replayResumeResp["is_idempotent_replay"] != true || replayResumeResp["provider_executed"] != false {
		t.Fatalf("expected replay after resume without provider execution, got %d %s", st, raw)
	}
	if env.prov.AuthorizeCalls() != 2 {
		t.Fatalf("replay after resume must NOT call provider, got %d", env.prov.AuthorizeCalls())
	}

	// 8. Cancel a paused ASK_USER tx (m3) -> resume fails with PAYMENT_CANCELLED_BY_USER, zero provider calls.
	st, askCancelResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, makePayload("TX_AP2_CANCEL_1", "IDEM_AP2_CANCEL_1", 90000, m3))
	if st != http.StatusOK || askCancelResp["decision"] != "ASK_USER" {
		t.Fatalf("expected ASK_USER before cancel, got %d %s", st, raw)
	}
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_AP2_CANCEL_1/cancel", aliceTok, map[string]any{"reason": "user declined"})
	if st != http.StatusOK {
		t.Fatalf("cancel failed: %d %s", st, raw)
	}
	cancelResume := makePayload("TX_AP2_CANCEL_1", "IDEM_AP2_CANCEL_1_RESUME", 90000, m3)
	cancelResume["resume_pending"] = true
	st, cancelResumeResp, raw := env.doJSON(http.MethodPost, "/v1/payments/ap2/execute", agentTok, cancelResume)
	if st != http.StatusOK || cancelResumeResp["decision"] != "BLOCK" || cancelResumeResp["state"] != "ABORTED" {
		t.Fatalf("expected BLOCK/ABORTED after cancel, got %d %s", st, raw)
	}
	if !strings.Contains(raw, "PAYMENT_CANCELLED_BY_USER") {
		t.Fatalf("expected PAYMENT_CANCELLED_BY_USER, got %s", raw)
	}

	// 9. Restart gateway with Python enabled -> persistence & VPEB export intact.
	env.restart(true)

	for _, txID := range []string{"TX_AP2_ALLOW_1", "TX_AP2_ASK_1"} {
		st, attView, raw := env.doJSON(http.MethodGet, "/v1/payments/"+txID, aliceTok, nil)
		if st != http.StatusOK || attView["state"] != "SUCCEEDED" || attView["ap2_verified"] != true {
			t.Fatalf("expected persisted SUCCEEDED AP2 payment %s post-restart, got %d %s", txID, st, raw)
		}
	}

	reqEv, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/payments/TX_AP2_ALLOW_1/evidence", nil)
	reqEv.Header.Set("Authorization", "Bearer "+aliceTok)
	evResp, err := http.DefaultClient.Do(reqEv)
	if err != nil {
		t.Fatalf("get AP2 VPEB evidence: %v", err)
	}
	var evBuf bytes.Buffer
	_, _ = evBuf.ReadFrom(evResp.Body)
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 VPEB evidence, got %d %s", evResp.StatusCode, evBuf.String())
	}
	rep, err := evidence.VerifyBundle(evBuf.Bytes(), nil)
	if err != nil || !rep.Valid {
		t.Fatalf("VPEB verification failed: err=%v rep=%+v", err, rep)
	}
	evText := evBuf.String()
	for _, must := range []string{"AP2_CORRELATION_RECORDED", "AP2_RECEIPT_RECORDED", "CLOSED_CHECKOUT_MANDATE", "CLOSED_PAYMENT_MANDATE", "MERCHANT_CHECKOUT_JWT"} {
		if !strings.Contains(evText, must) {
			t.Fatalf("expected VPEB evidence to include %q", must)
		}
	}

	// Verify resumed ASK_USER tx VPEB contains full chain: APPROVAL_ISSUED -> CONSUMED -> RESUMED_ALLOW -> PERMIT_ISSUED -> CAPTURED.
	reqAskEv, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/payments/TX_AP2_ASK_1/evidence", nil)
	reqAskEv.Header.Set("Authorization", "Bearer "+aliceTok)
	askEvResp, err := http.DefaultClient.Do(reqAskEv)
	if err != nil {
		t.Fatalf("get resumed AP2 VPEB evidence: %v", err)
	}
	var askEvBuf bytes.Buffer
	_, _ = askEvBuf.ReadFrom(askEvResp.Body)
	askEvResp.Body.Close()
	if askEvResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 resumed VPEB evidence, got %d %s", askEvResp.StatusCode, askEvBuf.String())
	}
	askRep, err := evidence.VerifyBundle(askEvBuf.Bytes(), nil)
	if err != nil || !askRep.Valid {
		t.Fatalf("resumed VPEB verification failed: err=%v rep=%+v", err, askRep)
	}
	for _, must := range []string{"USER_APPROVAL_ISSUED", "USER_APPROVAL_CONSUMED", "AUTHORIZATION_RESUMED_ALLOW", "PERMIT_ISSUED", "CAPTURED"} {
		if !strings.Contains(askEvBuf.String(), must) {
			t.Fatalf("expected resumed VPEB evidence to include %q", must)
		}
	}
}
