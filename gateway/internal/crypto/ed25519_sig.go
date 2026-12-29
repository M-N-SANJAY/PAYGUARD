package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

var (
	ErrInvalidEd25519PublicKey = errors.New("invalid Ed25519 public key (expected 32 bytes; private keys rejected)")
	ErrPrivateKeyRejected      = errors.New("private key material rejected; supply 32-byte Ed25519 public key only")
	ErrInvalidEd25519Signature = errors.New("invalid Ed25519 request signature")
)

// AgentHTTPSigPayload matches Rust CanonicalAgentHttpSigPayloadV1 byte-for-byte.
type AgentHTTPSigPayload struct {
	SchemaVersion string `json:"schema_version"`
	AgentID       string `json:"agent_id"`
	KeyID         string `json:"key_id"`
	TimestampUnix int64  `json:"timestamp_unix"`
	Nonce         string `json:"nonce"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	ContentType   string `json:"content_type"`
	BodySHA256Hex string `json:"body_sha256_hex"`
}

// NewAgentHTTPSigPayload constructs the versioned canonical signature payload.
func NewAgentHTTPSigPayload(agentID, keyID string, timestampUnix int64, nonce, method, path, contentType string, body []byte) AgentHTTPSigPayload {
	sum := sha256.Sum256(body)
	return AgentHTTPSigPayload{
		SchemaVersion: CanonicalAgentHTTPSigV1,
		AgentID:       agentID,
		KeyID:         keyID,
		TimestampUnix: timestampUnix,
		Nonce:         nonce,
		Method:        strings.ToUpper(strings.TrimSpace(method)),
		Path:          path,
		ContentType:   strings.TrimSpace(contentType),
		BodySHA256Hex: hex.EncodeToString(sum[:]),
	}
}

// SignAgentHTTPRequest signs the canonical payguard.agent-sig.v1 payload (for client/test use).
func SignAgentHTTPRequest(priv ed25519.PrivateKey, payload AgentHTTPSigPayload) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 private key length")
	}
	msg, err := CanonicalMarshal(payload)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, msg)
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyAgentHTTPRequest verifies a base64url-encoded Ed25519 signature over the canonical payload.
func VerifyAgentHTTPRequest(pub ed25519.PublicKey, payload AgentHTTPSigPayload, sigB64URL string) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidEd25519PublicKey
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sigB64URL))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrInvalidEd25519Signature
	}
	msg, err := CanonicalMarshal(payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sigBytes) {
		return ErrInvalidEd25519Signature
	}
	return nil
}

// DecodeEd25519PublicKey decodes a 32-byte Ed25519 public key from hex or base64url/standard base64.
// Explicitly rejects 64-byte values to prevent accidental private key submission.
func DecodeEd25519PublicKey(encoded string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, ErrInvalidEd25519PublicKey
	}
	var decoded []byte
	var err error
	if isAllHex(trimmed) {
		decoded, err = hex.DecodeString(trimmed)
	} else if b, e := base64.RawURLEncoding.DecodeString(trimmed); e == nil {
		decoded = b
	} else if b, e := base64.StdEncoding.DecodeString(trimmed); e == nil {
		decoded = b
	} else if b, e := base64.URLEncoding.DecodeString(trimmed); e == nil {
		decoded = b
	} else {
		return nil, ErrInvalidEd25519PublicKey
	}
	if err != nil {
		return nil, ErrInvalidEd25519PublicKey
	}
	if len(decoded) == ed25519.PrivateKeySize {
		return nil, ErrPrivateKeyRejected
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, ErrInvalidEd25519PublicKey
	}
	return ed25519.PublicKey(decoded), nil
}

// PublicKeyFingerprintSHA256 returns the SHA-256 digest of raw 32-byte Ed25519 public key bytes.
func PublicKeyFingerprintSHA256(pub ed25519.PublicKey) [32]byte {
	return sha256.Sum256(pub)
}
