package crypto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kynex/gateway/internal/crypto"
)

func TestCanonicalMarshalDeterminismNFCAndFloatRejection(t *testing.T) {
	a := map[string]any{"z": 1, "a": nil, "m": "hello <world> & friends"}
	b := map[string]any{"m": "hello <world> & friends", "z": 1, "a": nil}
	ba, err := crypto.CanonicalMarshal(a)
	if err != nil {
		t.Fatalf("CanonicalMarshal(a): %v", err)
	}
	bb, err := crypto.CanonicalMarshal(b)
	if err != nil {
		t.Fatalf("CanonicalMarshal(b): %v", err)
	}
	if !bytes.Equal(ba, bb) {
		t.Fatalf("canonical output differed: %s vs %s", ba, bb)
	}
	want := `{"a":null,"m":"hello <world> & friends","z":1}`
	if string(ba) != want {
		t.Fatalf("want %s, got %s", want, string(ba))
	}

	// NFC normalization + CRLF -> LF.
	nfd := map[string]any{"name": "Cafe\u0301\r\nline2"}
	nfc := map[string]any{"name": "Caf\u00e9\nline2"}
	h1, err := crypto.CanonicalSHA256Hex(nfd)
	if err != nil {
		t.Fatalf("CanonicalSHA256Hex(nfd): %v", err)
	}
	h2, err := crypto.CanonicalSHA256Hex(nfc)
	if err != nil {
		t.Fatalf("CanonicalSHA256Hex(nfc): %v", err)
	}
	if h1 != h2 {
		t.Fatalf("NFC mismatch: %s != %s", h1, h2)
	}

	// Duplicate key post-NFC normalization rejected.
	if _, err := crypto.CanonicalMarshal(map[string]any{"Cafe\u0301": 1, "Caf\u00e9": 2}); !errors.Is(err, crypto.ErrDuplicateNormalizedKey) {
		t.Fatalf("expected ErrDuplicateNormalizedKey, got %v", err)
	}

	// Floats rejected even if integral float64(100.0).
	if _, err := crypto.CanonicalMarshal(map[string]any{"amount": 100.5}); !errors.Is(err, crypto.ErrFloatingPointForbidden) {
		t.Fatalf("expected ErrFloatingPointForbidden for 100.5, got %v", err)
	}
	if _, err := crypto.CanonicalMarshal(map[string]any{"amount": float64(100)}); !errors.Is(err, crypto.ErrFloatingPointForbidden) {
		t.Fatalf("expected ErrFloatingPointForbidden for float64(100), got %v", err)
	}
}

func TestKeyManagerFailClosedAndFixtureRejection(t *testing.T) {
	t.Setenv("KYNEX_ENV", "production")
	t.Setenv("KYNEX_AGENT_AUTH_KEY", "")
	t.Setenv("KYNEX_APPROVAL_SIGNING_KEY", "")
	t.Setenv("KYNEX_PERMIT_SIGNING_KEY", "")
	t.Setenv("KYNEX_DATA_ENCRYPTION_KEY", "")

	if _, err := crypto.LoadKeyManagerFromEnv(); !errors.Is(err, crypto.ErrMissingRequiredKey) {
		t.Fatalf("production with missing keys must fail closed, got %v", err)
	}

	// Fixture/uniform keys rejected even in development mode.
	t.Setenv("KYNEX_ENV", "development")
	for _, fill := range []byte{0x00, 0x11, 0x22, 0x33, 0xff} {
		raw := bytes.Repeat([]byte{fill}, 32)
		spec := fmt.Sprintf("fix-k1:v1:%s", hex.EncodeToString(raw))
		if _, err := crypto.ParseKeyRing(crypto.PurposePermitSign, spec, false); !errors.Is(err, crypto.ErrForbiddenWeakOrFixture) {
			t.Fatalf("fill 0x%02x must be rejected, got %v", fill, err)
		}
	}
	var literalFixture [32]byte
	copy(literalFixture[:], []byte("kynex-test-fixture-key-000000000"))
	if !crypto.IsForbiddenWeakOrFixtureKey(literalFixture) {
		t.Fatalf("expected 32-byte fixture literal to be rejected")
	}
	var randKey [32]byte
	if _, err := rand.Read(randKey[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if crypto.IsForbiddenWeakOrFixtureKey(randKey) {
		t.Fatalf("unexpected rejection of random 32-byte key")
	}

	// Invalid KYNEX_ENV fails closed.
	t.Setenv("KYNEX_ENV", "bogus-mode")
	if _, err := crypto.LoadKeyManagerFromEnv(); !errors.Is(err, crypto.ErrInvalidRuntimeMode) {
		t.Fatalf("expected ErrInvalidRuntimeMode, got %v", err)
	}

	// Secret redaction in String/GoString.
	ring, err := crypto.GenerateEphemeralKeyRing(crypto.PurposePermitSign, "perm", 1)
	if err != nil {
		t.Fatalf("GenerateEphemeralKeyRing: %v", err)
	}
	spec := ring.FormatEnvSpec()
	secretHex := strings.SplitN(spec, ":", 3)[2]
	if strings.Contains(ring.Active().String(), secretHex) {
		t.Fatalf("VersionedKey.String leaked secret material!")
	}
}

func TestAES256GCMRoundTripTamperingAndRotation(t *testing.T) {
	ring, err := crypto.GenerateEphemeralKeyRing(crypto.PurposeDataEncryption, "enc-test", 1)
	if err != nil {
		t.Fatalf("GenerateEphemeralKeyRing: %v", err)
	}
	aad := crypto.AADContext{RecordType: "webauthn_challenge", RecordID: "chal-001", RecordVersion: 1}
	plaintext := []byte("sensitive webauthn session payload")

	seen := make(map[[12]byte]struct{}, 1000)
	for i := 0; i < 1000; i++ {
		env, err := crypto.Encrypt(ring, plaintext, aad)
		if err != nil {
			t.Fatalf("Encrypt iter %d: %v", i, err)
		}
		if _, dup := seen[env.Nonce]; dup {
			t.Fatalf("duplicate nonce detected at iter %d", i)
		}
		seen[env.Nonce] = struct{}{}
	}

	env, err := crypto.Encrypt(ring, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := crypto.Decrypt(ring, env, aad)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt failed: err=%v got=%q", err, got)
	}

	// Tamper ciphertext, tag, nonce, AAD, key.
	badCT := *env
	badCT.Ciphertext = append([]byte(nil), env.Ciphertext...)
	badCT.Ciphertext[0] ^= 0x01
	if _, err := crypto.Decrypt(ring, &badCT, aad); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("tampered ciphertext must fail, got %v", err)
	}

	badTag := *env
	badTag.Ciphertext = append([]byte(nil), env.Ciphertext...)
	badTag.Ciphertext[len(badTag.Ciphertext)-1] ^= 0x80
	if _, err := crypto.Decrypt(ring, &badTag, aad); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("tampered tag must fail, got %v", err)
	}

	badNonce := *env
	badNonce.Nonce[0] ^= 0x01
	if _, err := crypto.Decrypt(ring, &badNonce, aad); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("tampered nonce must fail, got %v", err)
	}

	if _, err := crypto.Decrypt(ring, env, crypto.AADContext{RecordType: "webauthn_challenge", RecordID: "chal-002", RecordVersion: 1}); err == nil {
		t.Fatalf("wrong AAD record_id must fail")
	}
	if _, err := crypto.Decrypt(ring, env, crypto.AADContext{RecordType: "other", RecordID: "chal-001", RecordVersion: 1}); err == nil {
		t.Fatalf("wrong AAD record_type must fail")
	}
	if _, err := crypto.Decrypt(ring, env, crypto.AADContext{RecordType: "webauthn_challenge", RecordID: "chal-001", RecordVersion: 2}); err == nil {
		t.Fatalf("wrong AAD version must fail")
	}

	otherRing, _ := crypto.GenerateEphemeralKeyRing(crypto.PurposeDataEncryption, "enc-test", 1)
	if _, err := crypto.Decrypt(otherRing, env, aad); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("wrong key must fail, got %v", err)
	}

	// Rotate to v2 and re-encrypt.
	raw2, _ := crypto.GenerateCSPRNGBytes(32)
	var k2Bytes [32]byte
	copy(k2Bytes[:], raw2)
	k2, _ := crypto.NewVersionedKey("enc-test-v2", 2, k2Bytes)
	if err := ring.Rotate(k2); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	env2, err := crypto.ReencryptToActive(ring, env, aad)
	if err != nil {
		t.Fatalf("ReencryptToActive: %v", err)
	}
	if env2.KeyVersion != 2 || env2.Nonce == env.Nonce {
		t.Fatalf("expected v2 and fresh nonce after rotation: %+v", env2)
	}
	got2, err := crypto.Decrypt(ring, env2, aad)
	if err != nil || !bytes.Equal(got2, plaintext) {
		t.Fatalf("Decrypt(v2) failed: %v", err)
	}
}

func TestEd25519RequestSigningAndPublicKeyDecoding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// Reject 64-byte private keys submitted where a public key is expected.
	if _, err := crypto.DecodeEd25519PublicKey(hex.EncodeToString(priv)); !errors.Is(err, crypto.ErrPrivateKeyRejected) {
		t.Fatalf("private key must be rejected, got %v", err)
	}
	decodedPub, err := crypto.DecodeEd25519PublicKey(hex.EncodeToString(pub))
	if err != nil || !bytes.Equal(decodedPub, pub) {
		t.Fatalf("DecodeEd25519PublicKey failed: %v", err)
	}

	body := []byte(`{"tx_id":"TX_1","amount":50000}`)
	payload := crypto.NewAgentHTTPSigPayload("AGENT_001", "key-ed-v1", 1798564534, "nonce-123", "POST", "/v1/payments/authorize", "application/json", body)
	sig, err := crypto.SignAgentHTTPRequest(priv, payload)
	if err != nil {
		t.Fatalf("SignAgentHTTPRequest: %v", err)
	}
	if err := crypto.VerifyAgentHTTPRequest(pub, payload, sig); err != nil {
		t.Fatalf("VerifyAgentHTTPRequest valid failed: %v", err)
	}

	tamperedBody := crypto.NewAgentHTTPSigPayload("AGENT_001", "key-ed-v1", 1798564534, "nonce-123", "POST", "/v1/payments/authorize", "application/json", []byte(`{"tx_id":"TX_1","amount":50001}`))
	if err := crypto.VerifyAgentHTTPRequest(pub, tamperedBody, sig); !errors.Is(err, crypto.ErrInvalidEd25519Signature) {
		t.Fatalf("tampered body must fail verification, got %v", err)
	}
	tamperedMethod := payload
	tamperedMethod.Method = "GET"
	if err := crypto.VerifyAgentHTTPRequest(pub, tamperedMethod, sig); !errors.Is(err, crypto.ErrInvalidEd25519Signature) {
		t.Fatalf("tampered method must fail verification, got %v", err)
	}
	tamperedPath := payload
	tamperedPath.Path = "/v1/payments/TX_1/dispatch"
	if err := crypto.VerifyAgentHTTPRequest(pub, tamperedPath, sig); !errors.Is(err, crypto.ErrInvalidEd25519Signature) {
		t.Fatalf("tampered path must fail verification, got %v", err)
	}
}
