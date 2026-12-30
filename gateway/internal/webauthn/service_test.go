package webauthn_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	pgwebauthn "github.com/payguard/gateway/internal/webauthn"
)

type virtualAuthenticator struct {
	priv      *ecdsa.PrivateKey
	credID    []byte
	signCount uint32
	rpID      string
	origin    string
}

func newVirtualAuthenticator(t *testing.T, rpID, origin string) *virtualAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("generate cred id: %v", err)
	}
	return &virtualAuthenticator{
		priv:   priv,
		credID: credID,
		rpID:   rpID,
		origin: origin,
	}
}

func (va *virtualAuthenticator) cosePublicKey(t *testing.T) []byte {
	t.Helper()
	x := va.priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := va.priv.PublicKey.Y.FillBytes(make([]byte, 32))
	coseMap := map[int]any{
		1:  2,  // kty: EC2
		3:  -7, // alg: ES256
		-1: 1,  // crv: P-256
		-2: x,
		-3: y,
	}
	b, err := cbor.Marshal(coseMap)
	if err != nil {
		t.Fatalf("marshal cose key: %v", err)
	}
	return b
}

func (va *virtualAuthenticator) createAttestationJSON(t *testing.T, challengeB64 string, overrideRPID, overrideOrigin string) []byte {
	t.Helper()
	rpID := va.rpID
	if overrideRPID != "" {
		rpID = overrideRPID
	}
	origin := va.origin
	if overrideOrigin != "" {
		origin = overrideOrigin
	}
	rpIDHash := sha256.Sum256([]byte(rpID))
	coseKey := va.cosePublicKey(t)

	// flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
	flags := byte(0x45)
	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], va.signCount)
	authData = append(authData, sc[:]...)
	authData = append(authData, make([]byte, 16)...) // AAGUID (zeros)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(va.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, va.credID...)
	authData = append(authData, coseKey...)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		t.Fatalf("marshal attestationObject: %v", err)
	}

	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}

	idStr := base64.RawURLEncoding.EncodeToString(va.credID)
	payload, err := json.Marshal(map[string]any{
		"id":    idStr,
		"rawId": idStr,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	})
	if err != nil {
		t.Fatalf("marshal creation response: %v", err)
	}
	return payload
}

func (va *virtualAuthenticator) createAssertionJSON(t *testing.T, challengeB64 string, signCount uint32, overrideRPID, overrideOrigin string, tamperSig bool) []byte {
	t.Helper()
	rpID := va.rpID
	if overrideRPID != "" {
		rpID = overrideRPID
	}
	origin := va.origin
	if overrideOrigin != "" {
		origin = overrideOrigin
	}
	rpIDHash := sha256.Sum256([]byte(rpID))

	// flags: UP (0x01) | UV (0x04) = 0x05
	var authData []byte
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, 0x05)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)

	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}
	cdHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, va.priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	if tamperSig {
		sig[len(sig)-1] ^= 0xff
	}

	idStr := base64.RawURLEncoding.EncodeToString(va.credID)
	payload, err := json.Marshal(map[string]any{
		"id":    idStr,
		"rawId": idStr,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	if err != nil {
		t.Fatalf("marshal assertion response: %v", err)
	}
	return payload
}

func extractChallengeFromCreation(t *testing.T, opts any) string {
	t.Helper()
	cc, ok := opts.(*protocol.CredentialCreation)
	if !ok {
		t.Fatalf("unexpected options type %T", opts)
	}
	return cc.Response.Challenge.String()
}

func extractChallengeFromAssertion(t *testing.T, opts any) string {
	t.Helper()
	ca, ok := opts.(*protocol.CredentialAssertion)
	if !ok {
		t.Fatalf("unexpected options type %T", opts)
	}
	return ca.Response.Challenge.String()
}

func newTestService(t *testing.T) (*pgwebauthn.Service, *auth.Store, *time.Time) {
	t.Helper()
	encRing, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeDataEncryption, "test-enc", 1)
	if err != nil {
		t.Fatalf("enc ring: %v", err)
	}
	km := &crypto.KeyManager{
		Mode:              crypto.ModeDevelopment,
		DataEncryptionKey: encRing,
	}
	store, err := auth.NewStore("admin-secret-for-webauthn-tests")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	cfg := pgwebauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "PAYGUARD",
		RPOrigins:     []string{"http://localhost:5173"},
		SessionTTL:    10 * time.Minute,
		ChallengeTTL:  3 * time.Minute,
	}
	svc, err := pgwebauthn.NewService(cfg, store, km)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	svc.SetNowFunc(func() time.Time { return now })
	return svc, store, &now
}

func TestWebAuthnRegistrationLoginReplayCloneRevokeAndSessions(t *testing.T) {
	ctx := context.Background()
	svc, _, now := newTestService(t)
	va := newVirtualAuthenticator(t, "localhost", "http://localhost:5173")

	// 1. Begin & finish registration.
	regBegin, err := svc.BeginRegistration(ctx, "alice@example.com", "Alice Owner")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	regChal := extractChallengeFromCreation(t, regBegin.Options)
	regResp := va.createAttestationJSON(t, regChal, "", "")
	regFinish, err := svc.FinishRegistration(ctx, regBegin.ChallengeID, regResp)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if regFinish.SessionToken == "" || regFinish.CredentialID == "" {
		t.Fatalf("expected non-empty session token and credential ID")
	}

	// 2. Replaying the same registration challenge fails with ErrChallengeConsumed.
	if _, err := svc.FinishRegistration(ctx, regBegin.ChallengeID, regResp); !errors.Is(err, auth.ErrChallengeConsumed) {
		t.Fatalf("expected ErrChallengeConsumed on registration replay, got %v", err)
	}

	// 3. Authenticate session token, rotate it, verify old revoked & new works.
	authed, err := svc.AuthenticateSession(ctx, regFinish.SessionToken)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if authed.User.Username != "alice@example.com" {
		t.Fatalf("unexpected user %s", authed.User.Username)
	}
	rotatedView, rotatedToken, err := svc.RotateSession(ctx, &authed.Session)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	if _, err := svc.AuthenticateSession(ctx, regFinish.SessionToken); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("old rotated session must be revoked, got %v", err)
	}
	if _, err := svc.AuthenticateSession(ctx, rotatedToken); err != nil {
		t.Fatalf("new rotated session must be valid: %v", err)
	}

	// 4. Revoke session (logout).
	if err := svc.RevokeSession(ctx, rotatedView.SessionID, authed.User.ID, "logout"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, err := svc.AuthenticateSession(ctx, rotatedToken); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("logged-out session must fail with ErrSessionRevoked, got %v", err)
	}

	// 5. Login with advancing sign_count=1 succeeds.
	authBegin, err := svc.BeginAuthentication(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	authChal := extractChallengeFromAssertion(t, authBegin.Options)
	authResp := va.createAssertionJSON(t, authChal, 1, "", "", false)
	authFinish, err := svc.FinishAuthentication(ctx, authBegin.ChallengeID, authResp)
	if err != nil {
		t.Fatalf("FinishAuthentication: %v", err)
	}
	if authFinish.SessionToken == "" {
		t.Fatalf("expected session token after login")
	}

	// 6. Replaying authentication challenge fails.
	if _, err := svc.FinishAuthentication(ctx, authBegin.ChallengeID, authResp); !errors.Is(err, auth.ErrChallengeConsumed) {
		t.Fatalf("expected ErrChallengeConsumed on login replay, got %v", err)
	}

	// 7. Wrong origin fails.
	badOriginBegin, err := svc.BeginAuthentication(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginAuthentication(badOrigin): %v", err)
	}
	badOriginResp := va.createAssertionJSON(t, extractChallengeFromAssertion(t, badOriginBegin.Options), 2, "", "https://evil.example", false)
	if _, err := svc.FinishAuthentication(ctx, badOriginBegin.ChallengeID, badOriginResp); err == nil {
		t.Fatalf("wrong origin must fail verification")
	}

	// 8. Wrong RP ID hash fails.
	badRPBegin, err := svc.BeginAuthentication(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginAuthentication(badRP): %v", err)
	}
	badRPResp := va.createAssertionJSON(t, extractChallengeFromAssertion(t, badRPBegin.Options), 2, "evil.example", "", false)
	if _, err := svc.FinishAuthentication(ctx, badRPBegin.ChallengeID, badRPResp); err == nil {
		t.Fatalf("wrong RP ID must fail verification")
	}

	// 9. Tampered assertion signature fails.
	tamperBegin, err := svc.BeginAuthentication(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginAuthentication(tamper): %v", err)
	}
	tamperResp := va.createAssertionJSON(t, extractChallengeFromAssertion(t, tamperBegin.Options), 2, "", "", true)
	if _, err := svc.FinishAuthentication(ctx, tamperBegin.ChallengeID, tamperResp); err == nil {
		t.Fatalf("tampered signature must fail verification")
	}

	// 10. Clone warning (reused sign_count=1 when stored sign_count=1) fails.
	cloneBegin, err := svc.BeginAuthentication(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginAuthentication(clone): %v", err)
	}
	cloneResp := va.createAssertionJSON(t, extractChallengeFromAssertion(t, cloneBegin.Options), 1, "", "", false)
	if _, err := svc.FinishAuthentication(ctx, cloneBegin.ChallengeID, cloneResp); !errors.Is(err, pgwebauthn.ErrAuthenticatorCloneDetected) {
		t.Fatalf("expected ErrAuthenticatorCloneDetected, got %v", err)
	}

	// 11. Expired challenge fails.
	expBegin, err := svc.BeginAuthentication(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BeginAuthentication(exp): %v", err)
	}
	expChal := extractChallengeFromAssertion(t, expBegin.Options)
	*now = now.Add(4 * time.Minute)
	if _, err := svc.FinishAuthentication(ctx, expBegin.ChallengeID, va.createAssertionJSON(t, expChal, 3, "", "", false)); !errors.Is(err, auth.ErrChallengeExpired) {
		t.Fatalf("expected ErrChallengeExpired, got %v", err)
	}

	// 12. Expired session fails.
	*now = now.Add(10 * time.Minute)
	if _, err := svc.AuthenticateSession(ctx, authFinish.SessionToken); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	// 13. Revoked credential cannot start a new login ceremony.
	if _, err := svc.RevokeCredential(ctx, authFinish.User.ID, regFinish.CredentialID, "lost device"); err != nil {
		t.Fatalf("RevokeCredential: %v", err)
	}
	if _, err := svc.BeginAuthentication(ctx, "alice@example.com"); !errors.Is(err, auth.ErrCredentialNotFound) {
		t.Fatalf("revoked credential must prevent login, got %v", err)
	}
}

func TestWebAuthnConfigProductionFailClosed(t *testing.T) {
	t.Setenv("PAYGUARD_WEBAUTHN_RP_ID", "")
	t.Setenv("PAYGUARD_WEBAUTHN_RP_ORIGINS", "")
	if _, err := pgwebauthn.ConfigFromEnv(crypto.ModeProduction); !errors.Is(err, pgwebauthn.ErrInvalidConfig) {
		t.Fatalf("production mode without RP ID must fail closed, got %v", err)
	}

	t.Setenv("PAYGUARD_WEBAUTHN_RP_ID", "payguard.example.com")
	t.Setenv("PAYGUARD_WEBAUTHN_RP_ORIGINS", "http://payguard.example.com")
	if _, err := pgwebauthn.ConfigFromEnv(crypto.ModeProduction); !errors.Is(err, pgwebauthn.ErrInvalidConfig) {
		t.Fatalf("production mode with non-HTTPS external origin must fail closed, got %v", err)
	}

	t.Setenv("PAYGUARD_WEBAUTHN_RP_ORIGINS", "https://payguard.example.com")
	cfg, err := pgwebauthn.ConfigFromEnv(crypto.ModeProduction)
	if err != nil {
		t.Fatalf("valid production WebAuthn config failed: %v", err)
	}
	if cfg.RPID != "payguard.example.com" || len(cfg.RPOrigins) != 1 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestWebAuthnBootstrapLockAndAuthenticatedPasskeyEnrollment(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t)
	va1 := newVirtualAuthenticator(t, "localhost", "http://localhost:5173")
	va2 := newVirtualAuthenticator(t, "localhost", "http://localhost:5173")

	// 1. Initially uninitialized and registration open.
	status, err := svc.GetEnrollmentStatus(ctx)
	if err != nil {
		t.Fatalf("GetEnrollmentStatus: %v", err)
	}
	if status.Initialized || !status.RegistrationOpen || status.RPID != "localhost" {
		t.Fatalf("unexpected initial enrollment status: %+v", status)
	}

	// 2. Cancelled first-user registration (begin without finish) must not lock out retry.
	aborted, err := svc.BeginRegistration(ctx, "owner@example.com", "Owner")
	if err != nil {
		t.Fatalf("first BeginRegistration: %v", err)
	}
	if aborted.ChallengeID == "" {
		t.Fatalf("expected challenge id")
	}
	status, err = svc.GetEnrollmentStatus(ctx)
	if err != nil {
		t.Fatalf("GetEnrollmentStatus after abort: %v", err)
	}
	if status.Initialized || !status.RegistrationOpen {
		t.Fatalf("aborted begin must keep enrollment open, got %+v", status)
	}

	// 3. Complete first-user registration.
	regBegin, err := svc.BeginRegistration(ctx, "owner@example.com", "Owner")
	if err != nil {
		t.Fatalf("retry BeginRegistration: %v", err)
	}
	regResp := va1.createAttestationJSON(t, extractChallengeFromCreation(t, regBegin.Options), "", "")
	regFinish, err := svc.FinishRegistration(ctx, regBegin.ChallengeID, regResp)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	ownerID := regFinish.User.ID

	// 4. Enrollment is now initialized and public registration is closed.
	status, err = svc.GetEnrollmentStatus(ctx)
	if err != nil {
		t.Fatalf("GetEnrollmentStatus after bootstrap: %v", err)
	}
	if !status.Initialized || status.RegistrationOpen {
		t.Fatalf("expected initialized=true registration_open=false, got %+v", status)
	}
	if _, err := svc.BeginRegistration(ctx, "attacker@example.com", "Attacker"); !errors.Is(err, auth.ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed for new username, got %v", err)
	}
	if _, err := svc.BeginRegistration(ctx, "owner@example.com", "Hijack"); !errors.Is(err, auth.ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed for existing username, got %v", err)
	}
	if _, err := svc.FinishRegistration(ctx, aborted.ChallengeID, va2.createAttestationJSON(t, extractChallengeFromCreation(t, aborted.Options), "", "")); !errors.Is(err, auth.ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed finishing stale bootstrap challenge, got %v", err)
	}

	// 5. Authenticated owner can add a second unique passkey.
	addBegin, err := svc.BeginAuthenticatedRegistration(ctx, ownerID)
	if err != nil {
		t.Fatalf("BeginAuthenticatedRegistration: %v", err)
	}
	addResp := va2.createAttestationJSON(t, extractChallengeFromCreation(t, addBegin.Options), "", "")
	addFinish, err := svc.FinishAuthenticatedRegistration(ctx, ownerID, addBegin.ChallengeID, addResp)
	if err != nil {
		t.Fatalf("FinishAuthenticatedRegistration: %v", err)
	}
	if addFinish.CredentialID == "" || addFinish.CredentialID == regFinish.CredentialID {
		t.Fatalf("expected distinct second credential ID")
	}

	// 6. Duplicate credential ID is rejected with ErrConflict.
	dupBegin, err := svc.BeginAuthenticatedRegistration(ctx, ownerID)
	if err != nil {
		t.Fatalf("BeginAuthenticatedRegistration(dup): %v", err)
	}
	dupResp := va2.createAttestationJSON(t, extractChallengeFromCreation(t, dupBegin.Options), "", "")
	if _, err := svc.FinishAuthenticatedRegistration(ctx, ownerID, dupBegin.ChallengeID, dupResp); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate credential ID, got %v", err)
	}

	// 7. Cross-user challenge finish is rejected with ErrForbidden.
	crossBegin, err := svc.BeginAuthenticatedRegistration(ctx, ownerID)
	if err != nil {
		t.Fatalf("BeginAuthenticatedRegistration(cross): %v", err)
	}
	va3 := newVirtualAuthenticator(t, "localhost", "http://localhost:5173")
	crossResp := va3.createAttestationJSON(t, extractChallengeFromCreation(t, crossBegin.Options), "", "")
	if _, err := svc.FinishAuthenticatedRegistration(ctx, "different-user-id", crossBegin.ChallengeID, crossResp); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-user finish, got %v", err)
	}

	// 8. Revoking all credentials does NOT reopen public registration.
	if _, err := svc.RevokeCredential(ctx, ownerID, regFinish.CredentialID, "cleanup"); err != nil {
		t.Fatalf("revoke cred 1: %v", err)
	}
	if _, err := svc.RevokeCredential(ctx, ownerID, addFinish.CredentialID, "cleanup"); err != nil {
		t.Fatalf("revoke cred 2: %v", err)
	}
	status, err = svc.GetEnrollmentStatus(ctx)
	if err != nil {
		t.Fatalf("GetEnrollmentStatus after revoke: %v", err)
	}
	if !status.Initialized || status.RegistrationOpen {
		t.Fatalf("revoking passkeys must not reopen public registration, got %+v", status)
	}
}
