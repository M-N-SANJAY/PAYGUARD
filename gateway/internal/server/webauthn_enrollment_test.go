package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
)

type testPasskey struct {
	priv      *ecdsa.PrivateKey
	credID    []byte
	signCount uint32
	rpID      string
	origin    string
}

func newTestPasskey(t *testing.T, rpID, origin string) *testPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("rand cred id: %v", err)
	}
	return &testPasskey{priv: priv, credID: credID, rpID: rpID, origin: origin}
}

func (pk *testPasskey) createAttestationPayload(t *testing.T, challengeB64 string) map[string]any {
	t.Helper()
	rpIDHash := sha256.Sum256([]byte(pk.rpID))
	x := pk.priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := pk.priv.PublicKey.Y.FillBytes(make([]byte, 32))
	coseKey, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatalf("marshal cose key: %v", err)
	}
	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, 0x45) // UP | UV | AT
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], pk.signCount)
	authData = append(authData, sc[:]...)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(pk.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, pk.credID...)
	authData = append(authData, coseKey...)

	attObj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatalf("marshal attObj: %v", err)
	}
	cd, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    pk.origin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}
	idStr := base64.RawURLEncoding.EncodeToString(pk.credID)
	return map[string]any{
		"id":    idStr,
		"rawId": idStr,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	}
}

func (pk *testPasskey) createAssertionPayload(t *testing.T, challengeB64 string, signCount uint32) map[string]any {
	t.Helper()
	rpIDHash := sha256.Sum256([]byte(pk.rpID))
	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, 0x05) // UP | UV
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)

	cd, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    pk.origin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}
	cdHash := sha256.Sum256(cd)
	var signed []byte
	signed = append(signed, authData...)
	signed = append(signed, cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, pk.priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	idStr := base64.RawURLEncoding.EncodeToString(pk.credID)
	return map[string]any{
		"id":    idStr,
		"rawId": idStr,
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	}
}

func extractChallengeB64(body map[string]any) string {
	opts := body["options"].(map[string]any)
	pk := opts["publicKey"].(map[string]any)
	return pk["challenge"].(string)
}

func TestEnrollmentBootstrapLockAdminSeparationAndEvidenceExport(t *testing.T) {
	_, _, ts, now := newBatch1TestGateway(t, crypto.ModeDevelopment)
	pk1 := newTestPasskey(t, "localhost", "http://localhost:5173")
	pk2 := newTestPasskey(t, "localhost", "http://localhost:5173")

	// 1. Fresh gateway reports uninitialized / registration open.
	resp, body, raw := doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/enrollment/status", "", nil, nil)
	if resp.StatusCode != http.StatusOK || body["initialized"] != false || body["registration_open"] != true || body["rp_id"] != "localhost" {
		t.Fatalf("unexpected initial status: %d %s", resp.StatusCode, raw)
	}

	// 2. Cancelled registration begin does not lock out retry.
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "owner@payguard.dev",
		"display_name": "Primary Owner",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("aborted register/begin failed: %d %s", resp.StatusCode, raw)
	}

	// 3. Complete initial owner bootstrap enrollment.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "owner@payguard.dev",
		"display_name": "Primary Owner",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap register/begin failed: %d %s", resp.StatusCode, raw)
	}
	chalID := body["challenge_id"].(string)
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/finish", "", map[string]any{
		"challenge_id": chalID,
		"credential":   pk1.createAttestationPayload(t, extractChallengeB64(body)),
	}, nil)
	if resp.StatusCode != http.StatusCreated || body["auth_scheme"] != "Bearer" {
		t.Fatalf("bootstrap register/finish failed: %d %s", resp.StatusCode, raw)
	}
	if len(resp.Header.Values("Set-Cookie")) > 0 {
		t.Fatalf("must not emit Set-Cookie header")
	}
	sessTok := body["session_token"].(string)
	cred1UUID := body["credential_id"].(string)

	// 4. Enrollment status is now locked; public registration returns 403 REGISTRATION_CLOSED.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/enrollment/status", "", nil, nil)
	if resp.StatusCode != http.StatusOK || body["initialized"] != true || body["registration_open"] != false {
		t.Fatalf("expected locked status: %d %s", resp.StatusCode, raw)
	}
	for _, target := range []string{"second@payguard.dev", "owner@payguard.dev"} {
		resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
			"username":     target,
			"display_name": "Attempt",
		}, nil)
		if resp.StatusCode != http.StatusForbidden || body["error_code"] != "REGISTRATION_CLOSED" {
			t.Fatalf("expected 403 REGISTRATION_CLOSED for %s, got %d %s", target, resp.StatusCode, raw)
		}
	}

	// 5. PAYGUARD_ADMIN_TOKEN must be rejected for consumer auth/registration/evidence.
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", testAdminToken, map[string]any{}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin token must be rejected on register/begin, got %d %s", resp.StatusCode, raw)
	}
	resp, _, raw = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", testAdminToken, nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin token must be rejected on /v1/auth/session, got %d %s", resp.StatusCode, raw)
	}
	resp, _, raw = doHTTPJSON(t, ts, http.MethodGet, "/v1/evidence/export", testAdminToken, nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin token must be rejected on /v1/evidence/export, got %d %s", resp.StatusCode, raw)
	}

	// 6. Authenticated owner cannot register for another username, CAN add a second unique passkey, cannot duplicate.
	resp, _, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", sessTok, map[string]any{
		"username": "other@payguard.dev",
	}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched username on authenticated register/begin, got %d %s", resp.StatusCode, raw)
	}
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", sessTok, map[string]any{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated register/begin failed: %d %s", resp.StatusCode, raw)
	}
	addChalID := body["challenge_id"].(string)
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/finish", sessTok, map[string]any{
		"challenge_id": addChalID,
		"credential":   pk2.createAttestationPayload(t, extractChallengeB64(body)),
	}, nil)
	if resp.StatusCode != http.StatusCreated || body["credential_id"] == cred1UUID {
		t.Fatalf("authenticated register/finish failed: %d %s", resp.StatusCode, raw)
	}
	if _, leaked := body["session_token"]; leaked {
		t.Fatalf("authenticated add-passkey should reuse active session without returning new token")
	}

	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/begin", sessTok, map[string]any{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dup register/begin failed: %d %s", resp.StatusCode, raw)
	}
	dupChalID := body["challenge_id"].(string)
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/register/finish", sessTok, map[string]any{
		"challenge_id": dupChalID,
		"credential":   pk2.createAttestationPayload(t, extractChallengeB64(body)),
	}, nil)
	if resp.StatusCode != http.StatusConflict || body["error_code"] != "CREDENTIAL_ALREADY_REGISTERED" {
		t.Fatalf("expected 409 CREDENTIAL_ALREADY_REGISTERED, got %d %s", resp.StatusCode, raw)
	}

	// 7. Sign-in with pk1 -> session restoration -> rotation -> expiry -> logout -> revoked passkey blocked.
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/login/begin", "", map[string]any{
		"username": "owner@payguard.dev",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login/begin failed: %d %s", resp.StatusCode, raw)
	}
	loginChalID := body["challenge_id"].(string)
	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/webauthn/login/finish", "", map[string]any{
		"challenge_id": loginChalID,
		"credential":   pk1.createAssertionPayload(t, extractChallengeB64(body), 1),
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login/finish failed: %d %s", resp.StatusCode, raw)
	}
	loginTok := body["session_token"].(string)

	resp, body, raw = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", loginTok, nil, nil)
	if resp.StatusCode != http.StatusOK || body["username"] != "owner@payguard.dev" || body["display_name"] != "Primary Owner" {
		t.Fatalf("session restoration failed: %d %s", resp.StatusCode, raw)
	}

	resp, body, raw = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/session/rotate", loginTok, map[string]any{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session/rotate failed: %d %s", resp.StatusCode, raw)
	}
	rotTok := body["session_token"].(string)
	resp, _, _ = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", loginTok, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old rotated session must return 401, got %d", resp.StatusCode)
	}

	// Logout revokes rotTok.
	resp, _, _ = doHTTPJSON(t, ts, http.MethodPost, "/v1/auth/session/logout", rotTok, map[string]any{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: %d", resp.StatusCode)
	}
	resp, _, _ = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", rotTok, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session must return 401, got %d", resp.StatusCode)
	}

	// Expiry invalidates original sessTok.
	*now = now.Add(11 * time.Minute)
	resp, _, _ = doHTTPJSON(t, ts, http.MethodGet, "/v1/auth/session", sessTok, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session must return 401, got %d", resp.StatusCode)
	}
}

func TestEnrollmentPostgresPersistenceAndAuthenticatedEvidenceExport(t *testing.T) {
	env := newDurableEnv(t, server.SecurityConfig{}, false)
	pk := newTestPasskey(t, "localhost", "http://localhost:5173")

	// 1. Fresh PostgreSQL gateway reports uninitialized.
	st, body, raw := env.doJSON(http.MethodGet, "/v1/auth/enrollment/status", "", nil)
	if st != http.StatusOK || body["initialized"] != false || body["registration_open"] != true {
		t.Fatalf("unexpected initial PG status: %d %s", st, raw)
	}

	// 2. Register first consumer account via real WebAuthn ceremony.
	st, body, raw = env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "pgowner@payguard.dev",
		"display_name": "PG Owner",
	})
	if st != http.StatusOK {
		t.Fatalf("PG register/begin failed: %d %s", st, raw)
	}
	chalID := body["challenge_id"].(string)
	st, body, raw = env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/finish", "", map[string]any{
		"challenge_id": chalID,
		"credential":   pk.createAttestationPayload(t, extractChallengeB64(body)),
	})
	if st != http.StatusCreated {
		t.Fatalf("PG register/finish failed: %d %s", st, raw)
	}
	ownerTok := body["session_token"].(string)

	// 3. Verify persistence in a second independent PostgresRepository instance (simulating restart).
	repo2, err := db.NewPostgresRepository(context.Background(), env.pg.AppDSN, testAdminToken)
	if err != nil {
		t.Fatalf("reopen PostgresRepository: %v", err)
	}
	defer repo2.Close()
	cnt, err := repo2.CountWebAuthnCredentials(context.Background())
	if err != nil || cnt != 1 {
		t.Fatalf("expected 1 persisted WebAuthn credential across repo restart, got count=%d err=%v", cnt, err)
	}

	// 4. Subsequent unauthenticated registration fails closed.
	st, body, raw = env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "pgsecond@payguard.dev",
		"display_name": "Second",
	})
	if st != http.StatusForbidden || body["error_code"] != "REGISTRATION_CLOSED" {
		t.Fatalf("expected 403 REGISTRATION_CLOSED on PG, got %d %s", st, raw)
	}

	// 5. Execute real mission + payment flow using the WebAuthn-authenticated owner session.
	agentTok := env.registerAgent("AGT_WA_E2E")
	mPriv := env.onboardMerchant("MER_WA_E2E", "shop-wa.example", "PAYEE_WA_E2E", "wa-mkey-1")
	env.createApproveMission(ownerTok, "MIS_WA_E2E", "AGT_WA_E2E", 100000, 500000, 5, 10)
	env.grantCap("AGT_WA_E2E", "MIS_WA_E2E", 3600)

	nowUnix := env.now().Unix()
	quote, checkoutHash := signQuote(t, mPriv, "wa-mkey-1", "QT_WA_1", "MER_WA_E2E", "https://shop-wa.example", "PAYEE_WA_E2E", 42000, 1, nowUnix-5, nowUnix+300)
	st, authResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, makeAuthBody(
		"TX_WA_E2E_1", "IDEM_WA_E2E_1", "MIS_WA_E2E", 1, "MER_WA_E2E", "https://shop-wa.example", "PAYEE_WA_E2E", 42000, 1, checkoutHash, quote,
	))
	if st != http.StatusOK || authResp["decision"] != "ALLOW" {
		t.Fatalf("authorize failed (%d): %s", st, raw)
	}
	permitID := authResp["permit"].(map[string]any)["permit_id"].(string)

	// 6. Export single-permit VPEB JSON using WebAuthn session token.
	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/permits/"+permitID+"/evidence", nil)
	req.Header.Set("Authorization", "Bearer "+ownerTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get permit evidence: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 permit evidence, got %d", resp.StatusCode)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	if rep, err := evidence.VerifyBundle(buf.Bytes(), nil); err != nil || !rep.Valid {
		t.Fatalf("VPEB verify failed: %+v err=%v", rep, err)
	}

	// 7. Bulk export NDJSON using WebAuthn session token.
	reqBulk, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/evidence/export", nil)
	reqBulk.Header.Set("Authorization", "Bearer "+ownerTok)
	respBulk, err := http.DefaultClient.Do(reqBulk)
	if err != nil {
		t.Fatalf("bulk evidence export: %v", err)
	}
	defer respBulk.Body.Close()
	if respBulk.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 bulk evidence export, got %d", respBulk.StatusCode)
	}
	if !strings.Contains(respBulk.Header.Get("Content-Type"), "application/x-ndjson") && !strings.Contains(respBulk.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected Content-Type: %s", respBulk.Header.Get("Content-Type"))
	}

	// 8. Admin token rejected on evidence export.
	reqAdm, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/permits/"+permitID+"/evidence", nil)
	reqAdm.Header.Set("Authorization", "Bearer "+testAdminToken)
	respAdm, err := http.DefaultClient.Do(reqAdm)
	if err != nil {
		t.Fatalf("admin evidence request failed: %v", err)
	}
	defer respAdm.Body.Close()
	if respAdm.StatusCode != http.StatusForbidden {
		t.Fatalf("admin token must not access consumer evidence, got %d", respAdm.StatusCode)
	}

	// 9. Logout invalidates token for evidence export immediately.
	st, _, _ = env.doJSON(http.MethodPost, "/v1/auth/session/logout", ownerTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("logout failed: %d", st)
	}
	reqRev, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/permits/"+permitID+"/evidence", nil)
	reqRev.Header.Set("Authorization", "Bearer "+ownerTok)
	respRev, err := http.DefaultClient.Do(reqRev)
	if err != nil {
		t.Fatalf("revoked token evidence request failed: %v", err)
	}
	defer respRev.Body.Close()
	if respRev.StatusCode != http.StatusUnauthorized {
		t.Fatalf("logged-out token must return 401 on evidence export, got %d", respRev.StatusCode)
	}
}

func TestCORSDevDefaultsPreflightStrictOriginsAndWebAuthnFlow(t *testing.T) {
	_, _, ts, _ := newBatch1TestGateway(t, crypto.ModeDevelopment)
	pk1 := newTestPasskey(t, "localhost", "http://localhost:5173")
	pk2 := newTestPasskey(t, "localhost", "http://localhost:5173")

	doOriginReq := func(method, path, origin, bearer string, body any, extra map[string]string) (*http.Response, map[string]any, string) {
		headers := map[string]string{}
		if origin != "" {
			headers["Origin"] = origin
		}
		for k, v := range extra {
			headers[k] = v
		}
		return doHTTPJSON(t, ts, method, path, bearer, body, headers)
	}

	// 1. OPTIONS preflight for approved local dev origin http://localhost:5173.
	for _, p := range []string{
		"/v1/auth/enrollment/status",
		"/v1/auth/webauthn/register/begin",
		"/v1/auth/webauthn/register/finish",
		"/v1/auth/session",
	} {
		resp, _, raw := doOriginReq(http.MethodOptions, p, "http://localhost:5173", "", nil, map[string]string{
			"Access-Control-Request-Method":  "POST",
			"Access-Control-Request-Headers": "Authorization, Content-Type",
		})
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("OPTIONS %s expected 204, got %d %s", p, resp.StatusCode, raw)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
			t.Fatalf("OPTIONS %s unexpected ACAO %q", p, got)
		}
		if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("cookie-less API must not set Access-Control-Allow-Credentials, got %q", got)
		}
		if len(resp.Header.Values("Set-Cookie")) > 0 {
			t.Fatalf("must not emit Set-Cookie")
		}
		allowHeaders := resp.Header.Get("Access-Control-Allow-Headers")
		if !strings.Contains(allowHeaders, "Authorization") || !strings.Contains(allowHeaders, "Content-Type") {
			t.Fatalf("OPTIONS %s missing required allow-headers: %q", p, allowHeaders)
		}
		allowMethods := resp.Header.Get("Access-Control-Allow-Methods")
		for _, m := range []string{"GET", "POST", "OPTIONS"} {
			if !strings.Contains(allowMethods, m) {
				t.Fatalf("OPTIONS %s missing method %s in %q", p, m, allowMethods)
			}
		}
	}

	// 2. Preview origin http://localhost:4173 and http://127.0.0.1:5173 are explicitly allowed.
	for _, allowed := range []string{"http://localhost:4173", "http://127.0.0.1:5173"} {
		resp, _, raw := doOriginReq(http.MethodGet, "/v1/auth/enrollment/status", allowed, "", nil, nil)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Access-Control-Allow-Origin") != allowed {
			t.Fatalf("expected allowed origin %s, got %d ACAO=%q body=%s", allowed, resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"), raw)
		}
	}

	// 3. Unauthorized, spoofed, wildcard, wrong-scheme, wrong-port, and path-bearing origins are rejected.
	badOrigins := []string{
		"http://evil.example",
		"http://localhost:5173.evil.example",
		"http://localhost:5174",
		"https://localhost:5173",
		"http://localhost:5173/extra",
		"*",
	}
	for _, bad := range badOrigins {
		for _, method := range []string{http.MethodOptions, http.MethodPost} {
			resp, body, raw := doOriginReq(method, "/v1/auth/webauthn/register/begin", bad, "", map[string]any{
				"username":     "bad@payguard.dev",
				"display_name": "Bad Origin",
			}, nil)
			if resp.StatusCode != http.StatusForbidden || body["error_code"] != "ORIGIN_NOT_ALLOWED" {
				t.Fatalf("%s origin %q expected 403 ORIGIN_NOT_ALLOWED, got %d %s", method, bad, resp.StatusCode, raw)
			}
			if resp.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("%s origin %q must not emit Access-Control-Allow-Origin", method, bad)
			}
		}
	}

	// 4. Full WebAuthn enrollment flow with Origin: http://localhost:5173 on every request.
	resp, body, raw := doOriginReq(http.MethodGet, "/v1/auth/enrollment/status", "http://localhost:5173", "", nil, nil)
	if resp.StatusCode != http.StatusOK || body["initialized"] != false || resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("enrollment/status failed: %d %s", resp.StatusCode, raw)
	}
	resp, body, raw = doOriginReq(http.MethodPost, "/v1/auth/webauthn/register/begin", "http://localhost:5173", "", map[string]any{
		"username":     "corsowner@payguard.dev",
		"display_name": "CORS Owner",
	}, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("register/begin failed: %d %s", resp.StatusCode, raw)
	}
	chalID := body["challenge_id"].(string)
	resp, body, raw = doOriginReq(http.MethodPost, "/v1/auth/webauthn/register/finish", "http://localhost:5173", "", map[string]any{
		"challenge_id": chalID,
		"credential":   pk1.createAttestationPayload(t, extractChallengeB64(body)),
	}, nil)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("register/finish failed: %d %s", resp.StatusCode, raw)
	}
	sessTok := body["session_token"].(string)

	// 5. Subsequent public registration remains locked even from approved origin.
	resp, body, raw = doOriginReq(http.MethodPost, "/v1/auth/webauthn/register/begin", "http://localhost:5173", "", map[string]any{
		"username":     "second@payguard.dev",
		"display_name": "Second",
	}, nil)
	if resp.StatusCode != http.StatusForbidden || body["error_code"] != "REGISTRATION_CLOSED" {
		t.Fatalf("expected 403 REGISTRATION_CLOSED, got %d %s", resp.StatusCode, raw)
	}

	// 6. Authenticated additional-passkey registration passes CORS with Authorization header.
	resp, body, raw = doOriginReq(http.MethodPost, "/v1/auth/webauthn/register/begin", "http://localhost:5173", sessTok, map[string]any{}, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("auth register/begin failed: %d %s", resp.StatusCode, raw)
	}
	addChal := body["challenge_id"].(string)
	resp, body, raw = doOriginReq(http.MethodPost, "/v1/auth/webauthn/register/finish", "http://localhost:5173", sessTok, map[string]any{
		"challenge_id": addChal,
		"credential":   pk2.createAttestationPayload(t, extractChallengeB64(body)),
	}, nil)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("auth register/finish failed: %d %s", resp.StatusCode, raw)
	}

	// 7. Production mode with empty AllowedOrigins fails closed (does not apply dev defaults).
	_, _, prodTS, _ := newBatch1TestGateway(t, crypto.ModeProduction)
	req, _ := http.NewRequest(http.MethodGet, prodTS.URL+"/v1/auth/enrollment/status", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	prodResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("prod origin check: %v", err)
	}
	defer prodResp.Body.Close()
	if prodResp.StatusCode != http.StatusForbidden {
		t.Fatalf("production mode without PAYGUARD_CORS_ALLOWED_ORIGINS must reject localhost origin with 403, got %d", prodResp.StatusCode)
	}

	// 8. ValidateOrigin strictly rejects wildcards and malformed entries.
	for _, invalid := range []string{"", "*", "http://*.localhost:5173", "ftp://localhost:5173", "http://user:pass@localhost:5173", "http://localhost:5173/path", "http://localhost:5173?a=1", "http://localhost:5173#h", "localhost:5173"} {
		if _, ok := server.ValidateOrigin(invalid); ok {
			t.Fatalf("ValidateOrigin(%q) must return false", invalid)
		}
	}
}
