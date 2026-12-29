package server_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/server"
	pgwebauthn "github.com/payguard/gateway/internal/webauthn"
	"github.com/payguard/gateway/internal/worker"
)

func newBatch1TestGateway(t *testing.T, mode crypto.RuntimeMode) (*auth.Store, *worker.Client, *httptest.Server, *time.Time) {
	t.Helper()
	root := findRepoRoot(t)
	agentRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeAgentAuth, "b1-agent", 1)
	if err != nil {
		t.Fatalf("agent ring: %v", err)
	}
	approvalRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeApprovalSign, "b1-approval", 1)
	if err != nil {
		t.Fatalf("approval ring: %v", err)
	}
	permitRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposePermitSign, "b1-permit", 1)
	if err != nil {
		t.Fatalf("permit ring: %v", err)
	}
	encRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeDataEncryption, "b1-enc", 1)
	if err != nil {
		t.Fatalf("enc ring: %v", err)
	}
	km := &crypto.KeyManager{
		Mode:              mode,
		AgentAuthKeys:     agentRing,
		ApprovalSignKeys:  approvalRing,
		PermitSignKeys:    permitRing,
		DataEncryptionKey: encRing,
	}

	wc, err := worker.Start(worker.Config{
		WorkerBin:     workerBinPath(t, root),
		WorkspaceRoot: root,
		ProviderMode:  "approve",
		EnvOverrides:  km.WorkerEnvOverrides(),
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
	now := time.Now().UTC().Truncate(time.Second)
	waSvc, err := pgwebauthn.NewService(pgwebauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "PAYGUARD",
		RPOrigins:     []string{"http://localhost:5173"},
		SessionTTL:    10 * time.Minute,
		ChallengeTTL:  3 * time.Minute,
	}, store, km)
	if err != nil {
		_ = wc.Close()
		t.Fatalf("new webauthn service: %v", err)
	}
	waSvc.SetNowFunc(func() time.Time { return now })

	srv, err := server.NewWithOptions(store, wc, nil, server.Options{
		KeyManager:      km,
		WebAuthn:        waSvc,
		AgentSigMaxSkew: 60 * time.Second,
		NowFunc:         func() time.Time { return now },
	})
	if err != nil {
		_ = wc.Close()
		t.Fatalf("NewWithOptions: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = wc.Close()
	})
	return store, wc, ts, &now
}

func doRawSigned(t *testing.T, ts *httptest.Server, method, path, agentID, keyID string, priv ed25519.PrivateKey, tsUnix int64, nonce string, body []byte, tamperBodyAfterSign bool) (int, map[string]any, string) {
	t.Helper()
	contentType := ""
	if len(body) > 0 {
		contentType = "application/json"
	}
	payload := crypto.NewAgentHTTPSigPayload(agentID, keyID, tsUnix, nonce, method, path, contentType, body)
	sig, err := crypto.SignAgentHTTPRequest(priv, payload)
	if err != nil {
		t.Fatalf("SignAgentHTTPRequest: %v", err)
	}
	wireBody := body
	if tamperBodyAfterSign {
		wireBody = bytes.Replace(body, []byte("50000"), []byte("50001"), 1)
	}
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(wireBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-Payguard-Agent-Id", agentID)
	req.Header.Set("X-Payguard-Key-Id", keyID)
	req.Header.Set("X-Payguard-Timestamp", strconv.FormatInt(tsUnix, 10))
	req.Header.Set("X-Payguard-Nonce", nonce)
	req.Header.Set("X-Payguard-Signature", sig)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	_ = json.Unmarshal(rawResp, &parsed)
	return resp.StatusCode, parsed, string(rawResp)
}

func doHTTPJSON(t *testing.T, ts *httptest.Server, method, path, bearer string, body any, extraHeaders map[string]string) (*http.Response, map[string]any, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, ts.URL+path, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	_ = json.Unmarshal(rawResp, &parsed)
	return resp, parsed, string(rawResp)
}

func TestEd25519AgentLifecycleReplayTamperSkewAndRotation(t *testing.T) {
	_, _, ts, now := newBatch1TestGateway(t, crypto.ModeDevelopment)

	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)

	// Reject 64-byte private key mistakenly submitted as public key.
	resp, body, raw := doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               "AGENT_ED_BAD",
		"display_name":           "Bad Key Agent",
		"requested_capabilities": []string{auth.CapabilityPaymentsCreate},
		"ed25519_public_key":     hex.EncodeToString(priv1),
	}, nil)
	if resp.StatusCode != http.StatusBadRequest || body["error_code"] != "INVALID_PUBLIC_KEY" {
		t.Fatalf("expected 400 INVALID_PUBLIC_KEY for 64-byte private key, got %d %s", resp.StatusCode, raw)
	}

	// Register Ed25519 agent bound to runtime MISSION_001 owner AGENT_001 (no raw bearer credential returned).
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               "AGENT_001",
		"display_name":           "Ed25519 Agent",
		"requested_capabilities": []string{auth.CapabilityPaymentsCreate},
		"ed25519_public_key":     base64.RawURLEncoding.EncodeToString(pub1),
		"ed25519_key_id":         "ed-k1",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register ed25519 agent failed: %d %s", resp.StatusCode, raw)
	}
	if _, leaked := body["agent_credential"]; leaked {
		t.Fatalf("Ed25519 registration must not return bearer agent_credential")
	}

	// Grant capability on MISSION_001.
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/AGENT_001/capabilities/grant", testAdminToken, map[string]any{
		"mission_id":         "MISSION_001",
		"scope":              auth.CapabilityPaymentsCreate,
		"expires_in_seconds": 3600,
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("grant capability failed: %d %s", resp.StatusCode, raw)
	}

	// Bearer downgrade attempt on Ed25519-only agent rejected.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/payments/authorize", "pg_agent_fake_bearer", map[string]any{
		"tx_id": "TX_DOWN",
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized || body["permit_issued"] != false {
		t.Fatalf("expected 401 blocked on bearer downgrade, got %d %s", resp.StatusCode, raw)
	}

	authReqBody, _ := json.Marshal(map[string]any{
		"tx_id":                    "TX_ED_1",
		"idempotency_key":          "ID_ED_1",
		"claimed_agent_id":         "AGENT_001",
		"mission_id":               "MISSION_001",
		"expected_mission_version": 1,
		"merchant_id":              "MERCHANT_AMAZON_IN",
		"checkout_domain":          "https://amazon.in",
		"payee_id":                 "PAYEE_AMAZON_IN_001",
		"currency":                 "INR",
		"expected_total_paise":     50000,
		"line_items": []map[string]any{
			{"item_id": "TKT-1", "title": "Concert Ticket", "quantity": 1, "unit_price_paise": 50000},
		},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 50000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  50000,
		},
		"checkout_hash": "chk_ed_1",
	})

	// Tampered body after signing rejected.
	status, body, raw := doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k1", priv1, now.Unix(), "nonce-tamper-01", authReqBody, true)
	if status != http.StatusUnauthorized || body["error_code"] != "INVALID_AGENT_SIGNATURE" {
		t.Fatalf("expected 401 INVALID_AGENT_SIGNATURE, got %d %s", status, raw)
	}

	// Stale timestamp outside skew window rejected.
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k1", priv1, now.Unix()-120, "nonce-stale-001", authReqBody, false)
	if status != http.StatusUnauthorized || body["error_code"] != "AGENT_REQUEST_TIMESTAMP_OUT_OF_WINDOW" {
		t.Fatalf("expected 401 AGENT_REQUEST_TIMESTAMP_OUT_OF_WINDOW, got %d %s", status, raw)
	}

	// Valid signed authorize -> ALLOW + permit.
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k1", priv1, now.Unix(), "nonce-valid-0001", authReqBody, false)
	if status != http.StatusOK || body["decision"] != "ALLOW" || body["permit_issued"] != true {
		t.Fatalf("expected ALLOW+permit for valid Ed25519 request, got %d %s", status, raw)
	}

	// Replay with same nonce -> 409 AGENT_REQUEST_REPLAY_DETECTED.
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k1", priv1, now.Unix(), "nonce-valid-0001", authReqBody, false)
	if status != http.StatusConflict || body["error_code"] != "AGENT_REQUEST_REPLAY_DETECTED" || body["permit_issued"] != false {
		t.Fatalf("expected 409 AGENT_REQUEST_REPLAY_DETECTED, got %d %s", status, raw)
	}

	// Signed dispatch -> PROVIDER_AUTHORIZED.
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/TX_ED_1/dispatch", "AGENT_001", "ed-k1", priv1, now.Unix(), "nonce-disp-0001", []byte("{}"), false)
	if status != http.StatusOK || body["outcome"] != "PROVIDER_AUTHORIZED" {
		t.Fatalf("expected PROVIDER_AUTHORIZED on signed dispatch, got %d %s", status, raw)
	}

	// Rotate key ed-k1 -> ed-k2.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/AGENT_001/keys/rotate", testAdminToken, map[string]any{
		"old_key_id":             "ed-k1",
		"new_key_id":             "ed-k2",
		"new_ed25519_public_key": base64.RawURLEncoding.EncodeToString(pub2),
	}, nil)
	if resp.StatusCode != http.StatusOK || body["key_id"] != "ed-k2" {
		t.Fatalf("rotate key failed: %d %s", resp.StatusCode, raw)
	}

	// Old key rejected as revoked.
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k1", priv1, now.Unix(), "nonce-oldkey-01", authReqBody, false)
	if status != http.StatusUnauthorized || body["error_code"] != "AGENT_KEY_REVOKED" {
		t.Fatalf("old rotated key must return 401 AGENT_KEY_REVOKED, got %d %s", status, raw)
	}

	// New key works.
	authReq2, _ := json.Marshal(map[string]any{
		"tx_id":                    "TX_ED_2",
		"idempotency_key":          "ID_ED_2",
		"claimed_agent_id":         "AGENT_001",
		"mission_id":               "MISSION_001",
		"expected_mission_version": 1,
		"merchant_id":              "MERCHANT_AMAZON_IN",
		"checkout_domain":          "https://amazon.in",
		"payee_id":                 "PAYEE_AMAZON_IN_001",
		"currency":                 "INR",
		"expected_total_paise":     50000,
		"line_items": []map[string]any{
			{"item_id": "TKT-2", "title": "Concert Ticket", "quantity": 1, "unit_price_paise": 50000},
		},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 50000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  50000,
		},
		"checkout_hash": "chk_ed_2",
	})
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k2", priv2, now.Unix(), "nonce-newkey-01", authReq2, false)
	if status != http.StatusOK || body["decision"] != "ALLOW" {
		t.Fatalf("new rotated key must succeed, got %d %s", status, raw)
	}

	// Revoke ed-k2 explicitly -> immediately rejected.
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/AGENT_001/keys/ed-k2/revoke", testAdminToken, map[string]any{"reason": "compromise"}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke key failed: %d %s", resp.StatusCode, raw)
	}
	status, body, raw = doRawSigned(t, ts, http.MethodPost, "/v1/payments/authorize", "AGENT_001", "ed-k2", priv2, now.Unix(), "nonce-revoked-1", authReq2, false)
	if status != http.StatusUnauthorized || body["error_code"] != "AGENT_KEY_REVOKED" {
		t.Fatalf("revoked key must return 401 AGENT_KEY_REVOKED, got %d %s", status, raw)
	}
}

func TestWebAuthnHTTPEndpointsCookieLessAndRoleSeparation(t *testing.T) {
	_, _, ts, _ := newBatch1TestGateway(t, crypto.ModeDevelopment)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	credIDStr := base64.RawURLEncoding.EncodeToString(credID)
	rpIDHash := sha256.Sum256([]byte("localhost"))

	assertNoSetCookie := func(resp *http.Response) {
		t.Helper()
		if len(resp.Header.Values("Set-Cookie")) > 0 {
			t.Fatalf("cookie-less API must NEVER emit Set-Cookie header: %v", resp.Header.Values("Set-Cookie"))
		}
	}

	// 1. Register begin
	resp, body, raw := doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "judge@payguard.dev",
		"display_name": "Judge User",
	}, nil)
	assertNoSetCookie(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register/begin failed: %d %s", resp.StatusCode, raw)
	}
	chalID := body["challenge_id"].(string)
	opts := body["options"].(map[string]any)
	pk := opts["publicKey"].(map[string]any)
	chalB64 := pk["challenge"].(string)

	// Build real ES256 attestationObject.
	x := priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := priv.PublicKey.Y.FillBytes(make([]byte, 32))
	coseKey, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, 0x45)
	authData = append(authData, 0, 0, 0, 0)
	authData = append(authData, make([]byte, 16)...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)
	attObj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": chalB64, "origin": "http://localhost:5173"})

	// 2. Register finish
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/finish", "", map[string]any{
		"challenge_id": chalID,
		"credential": map[string]any{
			"id":    credIDStr,
			"rawId": credIDStr,
			"type":  "public-key",
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
				"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
				"transports":        []string{"internal"},
			},
		},
	}, nil)
	assertNoSetCookie(resp)
	if resp.StatusCode != http.StatusCreated || body["auth_scheme"] != "Bearer" {
		t.Fatalf("register/finish failed: %d %s", resp.StatusCode, raw)
	}
	sessTok := body["session_token"].(string)
	regCredUUID := body["credential_id"].(string)

	// 3. Session check works with Bearer, ignores Cookie header.
	resp, _, _ = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", "", nil, map[string]string{
		"Cookie": "session=" + sessTok,
	})
	assertNoSetCookie(resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Cookie header must be ignored; expected 401, got %d", resp.StatusCode)
	}
	resp, body, raw = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", sessTok, nil, nil)
	assertNoSetCookie(resp)
	if resp.StatusCode != http.StatusOK || body["username"] != "judge@payguard.dev" {
		t.Fatalf("GET /v1/auth/session failed: %d %s", resp.StatusCode, raw)
	}

	// 4. Role separation: user session rejected on agent & admin routes.
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/payments/authorize", sessTok, map[string]any{"tx_id": "X"}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user session must be rejected (403) on /v1/payments/authorize, got %d %s", resp.StatusCode, raw)
	}
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/register", sessTok, map[string]any{"agent_id": "A"}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user session must be rejected (403) on /v1/agents/register, got %d %s", resp.StatusCode, raw)
	}

	// 5. Rotate session -> old rejected, new works.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/session/rotate", sessTok, map[string]any{}, nil)
	assertNoSetCookie(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session/rotate failed: %d %s", resp.StatusCode, raw)
	}
	newTok := body["session_token"].(string)
	resp, _, _ = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", sessTok, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old rotated session must fail 401, got %d", resp.StatusCode)
	}

	// 6. List & revoke credential, then logout.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/webauthn/credentials", newTok, nil, nil)
	if resp.StatusCode != http.StatusOK || len(body["credentials"].([]any)) != 1 {
		t.Fatalf("list credentials failed: %d %s", resp.StatusCode, raw)
	}
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/credentials/"+regCredUUID+"/revoke", newTok, map[string]any{"reason": "done"}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke credential failed: %d %s", resp.StatusCode, raw)
	}
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/session/logout", newTok, map[string]any{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: %d %s", resp.StatusCode, raw)
	}
	resp, _, _ = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", newTok, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("logged-out session must return 401, got %d", resp.StatusCode)
	}
}

func TestProductionModeFailClosedEd25519Required(t *testing.T) {
	_, _, ts, _ := newBatch1TestGateway(t, crypto.ModeProduction)

	resp, body, raw := doHTTPJSON(t, ts, http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               "AGENT_PROD_1",
		"display_name":           "Prod Agent",
		"requested_capabilities": []string{auth.CapabilityPaymentsCreate},
	}, nil)
	if resp.StatusCode != http.StatusBadRequest || body["error_code"] != "ED25519_PUBLIC_KEY_REQUIRED" {
		t.Fatalf("production mode must require ed25519_public_key on register, got %d %s", resp.StatusCode, raw)
	}

	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/payments/authorize", "pg_agent_legacy", map[string]any{"tx_id": "X"}, nil)
	if resp.StatusCode != http.StatusUnauthorized || body["error_code"] != "ED25519_SIGNATURE_REQUIRED" {
		t.Fatalf("production mode must reject bearer agent auth, got %d %s", resp.StatusCode, raw)
	}
}
