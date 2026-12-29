package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// RuntimeMode controls cryptographic configuration strictness.
type RuntimeMode string

const (
	ModeProduction  RuntimeMode = "production"
	ModeDevelopment RuntimeMode = "development"
	ModeTest        RuntimeMode = "test"
)

// KeyPurpose identifies isolated symmetric key domains.
type KeyPurpose string

const (
	PurposeAgentAuth      KeyPurpose = "AGENT_AUTH_HMAC"
	PurposeApprovalSign   KeyPurpose = "APPROVAL_SIGNING_HMAC"
	PurposePermitSign     KeyPurpose = "PERMIT_SIGNING_HMAC"
	PurposeDataEncryption KeyPurpose = "DATA_ENCRYPTION_AES256GCM"
)

func (p KeyPurpose) EnvVar() string {
	switch p {
	case PurposeAgentAuth:
		return "PAYGUARD_AGENT_AUTH_KEY"
	case PurposeApprovalSign:
		return "PAYGUARD_APPROVAL_SIGNING_KEY"
	case PurposePermitSign:
		return "PAYGUARD_PERMIT_SIGNING_KEY"
	case PurposeDataEncryption:
		return "PAYGUARD_DATA_ENCRYPTION_KEY"
	default:
		return ""
	}
}

func (p KeyPurpose) ShortName() string {
	switch p {
	case PurposeAgentAuth:
		return "agent-auth"
	case PurposeApprovalSign:
		return "approval"
	case PurposePermitSign:
		return "permit"
	case PurposeDataEncryption:
		return "data-enc"
	default:
		return "key"
	}
}

var (
	validKeyIDRe            = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)
	forbiddenFixtureLiteral = []byte("payguard-test-fixture-key-000000")

	ErrInvalidRuntimeMode     = errors.New("invalid PAYGUARD_ENV value; expected 'production' or 'development'")
	ErrMissingRequiredKey     = errors.New("missing required production cryptographic key")
	ErrInvalidKeySpec         = errors.New("invalid key specification")
	ErrForbiddenWeakOrFixture = errors.New("forbidden weak or fixture key rejected")
	ErrKeyNotFound            = errors.New("key not found in keyring")
)

// ParseRuntimeMode strictly parses PAYGUARD_ENV without silent fallback on unknown values.
func ParseRuntimeMode(raw string) (RuntimeMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "development", "dev":
		return ModeDevelopment, nil
	case "production", "prod":
		return ModeProduction, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidRuntimeMode, strings.TrimSpace(raw))
	}
}

// RuntimeModeFromEnv reads and strictly validates PAYGUARD_ENV.
func RuntimeModeFromEnv() (RuntimeMode, error) {
	return ParseRuntimeMode(os.Getenv("PAYGUARD_ENV"))
}

// GenerateCSPRNGBBytes fills a slice with cryptographically secure random bytes from the OS CSPRNG.
func GenerateCSPRNGBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("OS CSPRNG failure: %w", err)
	}
	return buf, nil
}

// IsForbiddenWeakOrFixtureKey rejects uniform keys (e.g., [0x00;32], [0x11;32], [0x22;32], [0x33;32])
// and the known static test literal.
func IsForbiddenWeakOrFixtureKey(key [32]byte) bool {
	allSame := true
	for i := 1; i < len(key); i++ {
		if key[i] != key[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}
	match := true
	for i := 0; i < len(key); i++ {
		if key[i] != forbiddenFixtureLiteral[i] {
			match = false
			break
		}
	}
	return match
}

// VersionedKey holds one 256-bit key with metadata. String/GoString redact secret material.
type VersionedKey struct {
	KeyID      string
	KeyVersion uint32
	secret     [32]byte
}

func (k VersionedKey) String() string {
	return fmt.Sprintf("VersionedKey{key_id=%s, version=%d, secret=[REDACTED]}", k.KeyID, k.KeyVersion)
}

func (k VersionedKey) GoString() string { return k.String() }

// FingerprintSHA256 returns SHA-256(key_id || ":" || key_version || ":" || secret) for non-secret metadata storage.
func (k VersionedKey) FingerprintSHA256() [32]byte {
	h := sha256.New()
	h.Write([]byte(k.KeyID))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatUint(uint64(k.KeyVersion), 10)))
	h.Write([]byte(":"))
	h.Write(k.secret[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewVersionedKey validates metadata and wraps a 32-byte key.
func NewVersionedKey(keyID string, keyVersion uint32, secret [32]byte) (VersionedKey, error) {
	if !validKeyIDRe.MatchString(keyID) {
		return VersionedKey{}, fmt.Errorf("%w: invalid key_id %q", ErrInvalidKeySpec, keyID)
	}
	if keyVersion == 0 {
		return VersionedKey{}, fmt.Errorf("%w: version must be >= 1", ErrInvalidKeySpec)
	}
	return VersionedKey{
		KeyID:      keyID,
		KeyVersion: keyVersion,
		secret:     secret,
	}, nil
}

// KeyRing manages an active versioned key plus retired keys for verification/decryption during rotation.
type KeyRing struct {
	mu      sync.RWMutex
	purpose KeyPurpose
	active  int
	keys    []VersionedKey
}

func decode32ByteSecret(raw string) ([32]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return [32]byte{}, errors.New("secret material is empty")
	}
	var decoded []byte
	var err error
	if len(trimmed) == 64 && isAllHex(trimmed) {
		decoded, err = hex.DecodeString(trimmed)
	} else if b, e := base64.StdEncoding.DecodeString(trimmed); e == nil {
		decoded = b
	} else if b, e := base64.RawURLEncoding.DecodeString(trimmed); e == nil {
		decoded = b
	} else if b, e := base64.URLEncoding.DecodeString(trimmed); e == nil {
		decoded = b
	} else {
		return [32]byte{}, errors.New("secret must be 64-char hex or base64 encoding of 32 bytes")
	}
	if err != nil {
		return [32]byte{}, errors.New("invalid hex encoding")
	}
	if len(decoded) != 32 {
		return [32]byte{}, fmt.Errorf("decoded secret must be exactly 32 bytes (got %d)", len(decoded))
	}
	var out [32]byte
	copy(out[:], decoded)
	return out, nil
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// ParseKeyRing parses comma-separated <key_id>:v<version>:<hex64_or_base64_32bytes>.
func ParseKeyRing(purpose KeyPurpose, spec string, allowFixture bool) (*KeyRing, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: %s spec is empty", ErrInvalidKeySpec, purpose)
	}
	entries := strings.Split(trimmed, ",")
	keys := make([]VersionedKey, 0, len(entries))
	seenIDs := make(map[string]struct{}, len(entries))
	seenVersions := make(map[uint32]struct{}, len(entries))

	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("%w: empty entry in %s list", ErrInvalidKeySpec, purpose)
		}
		parts := strings.SplitN(entry, ":", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("%w: %s expected <key_id>:v<version>:<secret>", ErrInvalidKeySpec, purpose)
		}
		keyID := strings.TrimSpace(parts[0])
		if !validKeyIDRe.MatchString(keyID) {
			return nil, fmt.Errorf("%w: invalid key_id %q", ErrInvalidKeySpec, keyID)
		}
		verRaw := strings.TrimSpace(parts[1])
		if len(verRaw) < 2 || (verRaw[0] != 'v' && verRaw[0] != 'V') {
			return nil, fmt.Errorf("%w: version must start with 'v' for %s", ErrInvalidKeySpec, keyID)
		}
		verNum, err := strconv.ParseUint(verRaw[1:], 10, 32)
		if err != nil || verNum == 0 {
			return nil, fmt.Errorf("%w: version must be >= 1 for %s", ErrInvalidKeySpec, keyID)
		}
		keyVer := uint32(verNum)
		if _, dup := seenIDs[keyID]; dup {
			return nil, fmt.Errorf("%w: duplicate key_id %q", ErrInvalidKeySpec, keyID)
		}
		if _, dup := seenVersions[keyVer]; dup {
			return nil, fmt.Errorf("%w: duplicate key_version v%d", ErrInvalidKeySpec, keyVer)
		}
		secret, err := decode32ByteSecret(parts[2])
		if err != nil {
			return nil, fmt.Errorf("%w: %s (%v)", ErrInvalidKeySpec, keyID, err)
		}
		if !allowFixture && IsForbiddenWeakOrFixtureKey(secret) {
			return nil, fmt.Errorf("%w: %s key_id=%s", ErrForbiddenWeakOrFixture, purpose, keyID)
		}
		vk, err := NewVersionedKey(keyID, keyVer, secret)
		if err != nil {
			return nil, err
		}
		seenIDs[keyID] = struct{}{}
		seenVersions[keyVer] = struct{}{}
		keys = append(keys, vk)
	}

	activeIdx := 0
	for i := 1; i < len(keys); i++ {
		if keys[i].KeyVersion > keys[activeIdx].KeyVersion {
			activeIdx = i
		}
	}
	return &KeyRing{purpose: purpose, active: activeIdx, keys: keys}, nil
}

// GenerateEphemeralKeyRing creates a fresh OS-CSPRNG key ring (used only when dev env vars are unset).
func GenerateEphemeralKeyRing(purpose KeyPurpose, prefix string, version uint32) (*KeyRing, error) {
	raw, err := GenerateCSPRNGBytes(32)
	if err != nil {
		return nil, err
	}
	var secret [32]byte
	copy(secret[:], raw)
	vk, err := NewVersionedKey(fmt.Sprintf("%s-v%d", prefix, version), version, secret)
	if err != nil {
		return nil, err
	}
	return &KeyRing{purpose: purpose, active: 0, keys: []VersionedKey{vk}}, nil
}

func (r *KeyRing) Purpose() KeyPurpose { return r.purpose }

func (r *KeyRing) Active() VersionedKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.keys[r.active]
}

func (r *KeyRing) Find(keyID string, version uint32) (VersionedKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.keys {
		if k.KeyID == keyID && k.KeyVersion == version {
			return k, true
		}
	}
	return VersionedKey{}, false
}

// Rotate adds a new non-weak key and promotes it to active while keeping retired keys for decryption/verification.
func (r *KeyRing) Rotate(newKey VersionedKey) error {
	if IsForbiddenWeakOrFixtureKey(newKey.secret) {
		return fmt.Errorf("%w: %s key_id=%s", ErrForbiddenWeakOrFixture, r.purpose, newKey.KeyID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.keys {
		if k.KeyID == newKey.KeyID || k.KeyVersion == newKey.KeyVersion {
			return fmt.Errorf("%w: duplicate key_id %q or version v%d", ErrInvalidKeySpec, newKey.KeyID, newKey.KeyVersion)
		}
	}
	r.keys = append(r.keys, newKey)
	r.active = len(r.keys) - 1
	return nil
}

func (r *KeyRing) FormatEnvSpec() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	parts := make([]string, len(r.keys))
	for i, k := range r.keys {
		parts[i] = fmt.Sprintf("%s:v%d:%s", k.KeyID, k.KeyVersion, hex.EncodeToString(k.secret[:]))
	}
	return strings.Join(parts, ",")
}

// AllKeys returns metadata-safe copies (String/GoString still redact secrets).
func (r *KeyRing) AllKeys() []VersionedKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]VersionedKey, len(r.keys))
	copy(out, r.keys)
	return out
}

// KeyManager owns all four isolated symmetric key rings for the gateway + worker pair.
type KeyManager struct {
	Mode              RuntimeMode
	AgentAuthKeys     *KeyRing
	ApprovalSignKeys  *KeyRing
	PermitSignKeys    *KeyRing
	DataEncryptionKey *KeyRing
}

// LoadKeyManagerFromEnv enforces fail-closed Production key loading and rejects weak/fixture keys in all modes.
func LoadKeyManagerFromEnv() (*KeyManager, error) {
	mode, err := RuntimeModeFromEnv()
	if err != nil {
		return nil, err
	}
	load := func(p KeyPurpose) (*KeyRing, error) {
		val := strings.TrimSpace(os.Getenv(p.EnvVar()))
		if val != "" {
			return ParseKeyRing(p, val, false)
		}
		if mode == ModeProduction {
			return nil, fmt.Errorf("%w: %s", ErrMissingRequiredKey, p.EnvVar())
		}
		return GenerateEphemeralKeyRing(p, "dev-ephemeral-"+p.ShortName(), 1)
	}
	agentRing, err := load(PurposeAgentAuth)
	if err != nil {
		return nil, err
	}
	approvalRing, err := load(PurposeApprovalSign)
	if err != nil {
		return nil, err
	}
	permitRing, err := load(PurposePermitSign)
	if err != nil {
		return nil, err
	}
	encRing, err := load(PurposeDataEncryption)
	if err != nil {
		return nil, err
	}
	return &KeyManager{
		Mode:              mode,
		AgentAuthKeys:     agentRing,
		ApprovalSignKeys:  approvalRing,
		PermitSignKeys:    permitRing,
		DataEncryptionKey: encRing,
	}, nil
}

// WorkerEnvOverrides emits env entries synchronizing mode and versioned keys into the child Rust worker.
// Callers must never log the returned slice.
func (km *KeyManager) WorkerEnvOverrides() []string {
	modeVal := string(km.Mode)
	if km.Mode == ModeTest {
		modeVal = string(ModeDevelopment)
	}
	return []string{
		"PAYGUARD_ENV=" + modeVal,
		PurposeAgentAuth.EnvVar() + "=" + km.AgentAuthKeys.FormatEnvSpec(),
		PurposeApprovalSign.EnvVar() + "=" + km.ApprovalSignKeys.FormatEnvSpec(),
		PurposePermitSign.EnvVar() + "=" + km.PermitSignKeys.FormatEnvSpec(),
		PurposeDataEncryption.EnvVar() + "=" + km.DataEncryptionKey.FormatEnvSpec(),
	}
}

// DeriveInternalWorkerAgentToken deterministically derives an internal-only HMAC binding token
// so Ed25519-only agents can authenticate inside the persistent Rust worker without storing or
// returning any raw bearer credential to clients.
func (km *KeyManager) DeriveInternalWorkerAgentToken(agentID string) string {
	active := km.AgentAuthKeys.Active()
	mac := hmac.New(sha256.New, active.secret[:])
	mac.Write([]byte("worker-agent-binding:"))
	mac.Write([]byte(agentID))
	return "pg_wrk_" + hex.EncodeToString(mac.Sum(nil))
}

// SignMissionApproval computes an HMAC-SHA256 tag binding a human user approval to an exact
// Mission ID, version, and canonical digest using the active approval signing key.
func (km *KeyManager) SignMissionApproval(missionID string, version uint64, digestHex, userID string) (keyID string, tag [32]byte) {
	active := km.ApprovalSignKeys.Active()
	mac := hmac.New(sha256.New, active.secret[:])
	mac.Write([]byte("mission-approval.v1:"))
	mac.Write([]byte(missionID))
	mac.Write([]byte(":"))
	mac.Write([]byte(strconv.FormatUint(version, 10)))
	mac.Write([]byte(":"))
	mac.Write([]byte(digestHex))
	mac.Write([]byte(":"))
	mac.Write([]byte(userID))
	copy(tag[:], mac.Sum(nil))
	return active.KeyID, tag
}

// SignApprovalV2 signs a canonical transaction-level approval bound to exact Mission version and digest.
// Produces bytes verifiable directly by Rust's AuthorizationEngine::evaluate_authoritative.
func (km *KeyManager) SignApprovalV2(payload CanonicalApprovalPayloadV2) (keyID string, tag [32]byte, err error) {
	active := km.ApprovalSignKeys.Active()
	payload.SchemaVersion = CanonicalApprovalV2
	payload.SigningKeyID = active.KeyID
	tag, err = CanonicalHMACSHA256(active.secret[:], payload)
	if err != nil {
		return "", [32]byte{}, err
	}
	return active.KeyID, tag, nil
}
