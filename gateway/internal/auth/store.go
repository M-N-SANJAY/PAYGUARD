package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// CapabilityPaymentsCreate is the narrow initial payment capability supported in Phase 2.
const CapabilityPaymentsCreate = "payments:create"

const maxGrantTTLSeconds = 30 * 24 * 60 * 60

var (
	validIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{3,64}$`)

	ErrEmptyAdminToken    = errors.New("admin token must be non-empty")
	ErrInvalidAgentID     = errors.New("agent_id must match ^[A-Za-z0-9_-]{3,64}$")
	ErrInvalidDisplayName = errors.New("display_name must be 1..128 characters")
	ErrInvalidMissionID   = errors.New("mission_id must match ^[A-Za-z0-9_-]{3,64}$")
	ErrInvalidCapability  = errors.New("unsupported capability scope; only 'payments:create' is supported")
	ErrInvalidExpiry      = errors.New("expires_in_seconds must be between 1 and 2592000")
	ErrAgentAlreadyExists = errors.New("agent already registered")
	ErrAgentNotFound      = errors.New("agent not registered")
	ErrGrantNotFound      = errors.New("capability grant not found")
)

// AgentRecord stores registered agent metadata and the SHA-256 hash of its credential (optional for Ed25519-only agents).
// Raw bearer credentials are never persisted in the store.
type AgentRecord struct {
	AgentID               string
	OwnerUserID           *string
	DisplayName           string
	RequestedCapabilities []string
	TokenHash             [32]byte
	HasTokenHash          bool
	RequireEd25519        bool
	AP2PublicJWK          json.RawMessage
	Status                string
	RegisteredAt          time.Time
}

// CapabilityGrant represents an explicit administrative grant binding an agent to a Mission scope.
type CapabilityGrant struct {
	GrantID      string     `json:"grant_id"`
	AgentID      string     `json:"agent_id"`
	MissionID    string     `json:"mission_id"`
	Scope        string     `json:"scope"`
	IssuedAt     time.Time  `json:"issued_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Revoked      bool       `json:"revoked"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
}

// TxOwnership records which authenticated agent and Mission own an authorized tx_id.
type TxOwnership struct {
	AgentID   string
	MissionID string
}

// CapabilityError is returned when a required payment capability check fails.
type CapabilityError struct {
	Code    string
	Message string
}

func (e *CapabilityError) Error() string {
	return e.Code + ": " + e.Message
}

type grantKey struct {
	AgentID   string
	MissionID string
	Scope     string
}

type memSession struct {
	ID                   string
	UserID               string
	TokenHash            [32]byte
	AuthMethod           string
	WebAuthnCredentialID *string
	CreatedAt            time.Time
	ExpiresAt            time.Time
	RevokedAt            *time.Time
	RevokeReason         string
}

type memNonceKey struct {
	AgentID string
	Nonce   string
}

// Store is the in-memory registry implementing auth.Backend for zero-DB unit tests and dev fallback.
type Store struct {
	mu             sync.RWMutex
	adminTokenHash [32]byte
	agentsByID     map[string]*AgentRecord
	agentIDByHash  map[[32]byte]string
	agentKeys      map[string]*AgentKeyRecord
	agentNonces    map[memNonceKey]NonceRecord
	grants         map[grantKey]*CapabilityGrant
	txOwners       map[string]TxOwnership
	grantCounter   uint64

	usersByID       map[string]*UserRecord
	userIDByName    map[string]string
	credsByID       map[string]*WebAuthnCredentialRecord
	challengesByID  map[string]*WebAuthnChallengeRecord
	sessionsByID    map[string]*memSession
	sessionIDByHash map[[32]byte]string
	keyMeta         map[string]KeyMetadataRecord
}

var _ Backend = (*Store)(nil)

// NewStore creates a new in-memory Store protected by the given non-empty admin token.
func NewStore(adminToken string) (*Store, error) {
	if strings.TrimSpace(adminToken) == "" {
		return nil, ErrEmptyAdminToken
	}
	return &Store{
		adminTokenHash:  HashToken(adminToken),
		agentsByID:      make(map[string]*AgentRecord),
		agentIDByHash:   make(map[[32]byte]string),
		agentKeys:       make(map[string]*AgentKeyRecord),
		agentNonces:     make(map[memNonceKey]NonceRecord),
		grants:          make(map[grantKey]*CapabilityGrant),
		txOwners:        make(map[string]TxOwnership),
		usersByID:       make(map[string]*UserRecord),
		userIDByName:    make(map[string]string),
		credsByID:       make(map[string]*WebAuthnCredentialRecord),
		challengesByID:  make(map[string]*WebAuthnChallengeRecord),
		sessionsByID:    make(map[string]*memSession),
		sessionIDByHash: make(map[[32]byte]string),
		keyMeta:         make(map[string]KeyMetadataRecord),
	}, nil
}

// HashToken returns the SHA-256 hash of a raw bearer token.
func HashToken(raw string) [32]byte {
	return sha256.Sum256([]byte(raw))
}

func constantTimeHashEqual(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// GenerateAgentToken creates a cryptographically random 256-bit agent bearer token and its SHA-256 hash.
func GenerateAgentToken() (string, [32]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate random token: %w", err)
	}
	raw := "pg_agent_" + base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashToken(raw), nil
}

// GenerateSessionToken creates a cryptographically random 256-bit user session bearer token and its SHA-256 hash.
func GenerateSessionToken() (string, [32]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate session token: %w", err)
	}
	raw := "pg_sess_" + base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashToken(raw), nil
}

func generateRandomID(prefix string) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s_%s", prefix, base64.RawURLEncoding.EncodeToString(buf)), nil
}

func generateUUIDv4() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16]), nil
}

// VerifyAdmin validates an administrative bearer token in constant time.
func (s *Store) VerifyAdmin(rawToken string) (isAdmin bool, isNonAdminPrincipal bool) {
	if rawToken == "" {
		return false, false
	}
	presented := HashToken(rawToken)
	s.mu.RLock()
	defer s.mu.RUnlock()

	if constantTimeHashEqual(presented, s.adminTokenHash) {
		return true, false
	}
	if agentID, ok := s.agentIDByHash[presented]; ok {
		if rec, exists := s.agentsByID[agentID]; exists && rec.HasTokenHash && constantTimeHashEqual(presented, rec.TokenHash) {
			return false, true
		}
	}
	if sessID, ok := s.sessionIDByHash[presented]; ok {
		if sess, exists := s.sessionsByID[sessID]; exists && sess.RevokedAt == nil {
			return false, true
		}
	}
	return false, false
}

// AuthenticateAgent resolves a bearer token strictly server-side from the registry.
func (s *Store) AuthenticateAgent(rawToken string) (agentID string, isAdmin bool, ok bool) {
	id, nonAgent, _, authed := s.AuthenticateAgentBearer(context.Background(), rawToken)
	if nonAgent {
		return "", true, false
	}
	if !authed {
		return "", false, false
	}
	return id.AgentID, false, true
}

// AuthenticateAgentBearer resolves an agent bearer token and distinguishes admin/user tokens.
func (s *Store) AuthenticateAgentBearer(_ context.Context, rawToken string) (*AgentIdentity, bool, string, bool) {
	if rawToken == "" {
		return nil, false, "MISSING_OR_INVALID_AUTH", false
	}
	presented := HashToken(rawToken)
	s.mu.RLock()
	defer s.mu.RUnlock()

	if constantTimeHashEqual(presented, s.adminTokenHash) {
		return nil, true, "AGENT_CREDENTIAL_REQUIRED", false
	}
	if _, isUser := s.sessionIDByHash[presented]; isUser || strings.HasPrefix(rawToken, "pg_sess_") {
		return nil, true, "AGENT_CREDENTIAL_REQUIRED", false
	}
	id, exists := s.agentIDByHash[presented]
	if !exists {
		return nil, false, "AGENT_AUTHENTICATION_FAILED", false
	}
	rec, recExists := s.agentsByID[id]
	if !recExists || !rec.HasTokenHash || !constantTimeHashEqual(presented, rec.TokenHash) {
		return nil, false, "AGENT_AUTHENTICATION_FAILED", false
	}
	if rec.Status != "ACTIVE" {
		return nil, false, "AGENT_REVOKED", false
	}
	return &AgentIdentity{
		AgentID:        rec.AgentID,
		OwnerUserID:    rec.OwnerUserID,
		DisplayName:    rec.DisplayName,
		RequireEd25519: rec.RequireEd25519,
		AP2PublicJWK:   rec.AP2PublicJWK,
		Status:         rec.Status,
	}, false, "", true
}

// ValidateNewAgent validates agent registration parameters without mutating state.
func (s *Store) ValidateNewAgent(_ context.Context, agentID, displayName string, requestedCaps []string) error {
	if !validIDPattern.MatchString(agentID) {
		return ErrInvalidAgentID
	}
	trimmedName := strings.TrimSpace(displayName)
	if trimmedName == "" || len(trimmedName) > 128 {
		return ErrInvalidDisplayName
	}
	if len(requestedCaps) == 0 {
		return ErrInvalidCapability
	}
	for _, capScope := range requestedCaps {
		if capScope != CapabilityPaymentsCreate {
			return ErrInvalidCapability
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.agentsByID[agentID]; exists {
		return ErrAgentAlreadyExists
	}
	return nil
}

// RegisterAgent inserts a validated agent and optional initial Ed25519 public key.
func (s *Store) RegisterAgent(_ context.Context, params RegisterAgentParams) (*AgentRecord, *AgentKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[params.AgentID]; exists {
		return nil, nil, ErrAgentAlreadyExists
	}
	copyCaps := make([]string, len(params.RequestedCapabilities))
	copy(copyCaps, params.RequestedCapabilities)
	rec := &AgentRecord{
		AgentID:               params.AgentID,
		OwnerUserID:           params.OwnerUserID,
		DisplayName:           strings.TrimSpace(params.DisplayName),
		RequestedCapabilities: copyCaps,
		RequireEd25519:        params.RequireEd25519,
		AP2PublicJWK:          params.AP2PublicJWK,
		Status:                "ACTIVE",
		RegisteredAt:          params.RegisteredAt.UTC(),
	}
	if params.TokenHash != nil {
		rec.TokenHash = *params.TokenHash
		rec.HasTokenHash = true
		s.agentIDByHash[rec.TokenHash] = rec.AgentID
	}
	var keyRec *AgentKeyRecord
	if len(params.InitialPublicKey) == ed25519.PublicKeySize {
		keyID := params.InitialKeyID
		if keyID == "" {
			keyID = params.AgentID + "-ed25519-v1"
		}
		if _, exists := s.agentKeys[keyID]; exists {
			return nil, nil, ErrAgentKeyAlreadyExists
		}
		pubCopy := append([]byte(nil), params.InitialPublicKey...)
		fp := sha256.Sum256(pubCopy)
		keyRec = &AgentKeyRecord{
			KeyID:                keyID,
			AgentID:              params.AgentID,
			KeyVersion:           1,
			Algorithm:            "ED25519",
			PublicKeyBytes:       pubCopy,
			PublicKeyFingerprint: fp,
			Status:               "ACTIVE",
			CreatedAt:            params.RegisteredAt.UTC(),
		}
		s.agentKeys[keyID] = keyRec
	}
	s.agentsByID[rec.AgentID] = rec
	return rec, keyRec, nil
}

// CommitAgent preserves compatibility with direct in-memory callers.
func (s *Store) CommitAgent(record *AgentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[record.AgentID]; exists {
		return ErrAgentAlreadyExists
	}
	copyCaps := make([]string, len(record.RequestedCapabilities))
	copy(copyCaps, record.RequestedCapabilities)
	stored := &AgentRecord{
		AgentID:               record.AgentID,
		OwnerUserID:           record.OwnerUserID,
		DisplayName:           record.DisplayName,
		RequestedCapabilities: copyCaps,
		TokenHash:             record.TokenHash,
		HasTokenHash:          true,
		RequireEd25519:        record.RequireEd25519,
		AP2PublicJWK:          record.AP2PublicJWK,
		Status:                "ACTIVE",
		RegisteredAt:          record.RegisteredAt,
	}
	s.agentsByID[stored.AgentID] = stored
	s.agentIDByHash[stored.TokenHash] = stored.AgentID
	return nil
}

func (s *Store) GetAgentAndKey(_ context.Context, agentID, keyID string) (*AgentIdentity, *AgentKeyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agent, exists := s.agentsByID[agentID]
	if !exists {
		return nil, nil, ErrAgentNotFound
	}
	ident := &AgentIdentity{
		AgentID:        agent.AgentID,
		OwnerUserID:    agent.OwnerUserID,
		DisplayName:    agent.DisplayName,
		RequireEd25519: agent.RequireEd25519,
		AP2PublicJWK:   agent.AP2PublicJWK,
		Status:         agent.Status,
	}
	if keyID == "" {
		return ident, nil, nil
	}
	key, kExists := s.agentKeys[keyID]
	if !kExists || key.AgentID != agentID {
		return ident, nil, ErrAgentKeyNotFound
	}
	copied := *key
	copied.PublicKeyBytes = append([]byte(nil), key.PublicKeyBytes...)
	return ident, &copied, nil
}

func (s *Store) nextAgentKeyVersionLocked(agentID string) uint32 {
	var maxV uint32
	for _, k := range s.agentKeys {
		if k.AgentID == agentID && k.KeyVersion > maxV {
			maxV = k.KeyVersion
		}
	}
	return maxV + 1
}

func (s *Store) AddAgentKey(_ context.Context, agentID, keyID string, pub ed25519.PublicKey, now time.Time) (*AgentKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[agentID]; !exists {
		return nil, ErrAgentNotFound
	}
	if _, exists := s.agentKeys[keyID]; exists {
		return nil, ErrAgentKeyAlreadyExists
	}
	pubCopy := append([]byte(nil), pub...)
	fp := sha256.Sum256(pubCopy)
	for _, k := range s.agentKeys {
		if k.PublicKeyFingerprint == fp {
			return nil, ErrAgentKeyAlreadyExists
		}
	}
	rec := &AgentKeyRecord{
		KeyID:                keyID,
		AgentID:              agentID,
		KeyVersion:           s.nextAgentKeyVersionLocked(agentID),
		Algorithm:            "ED25519",
		PublicKeyBytes:       pubCopy,
		PublicKeyFingerprint: fp,
		Status:               "ACTIVE",
		CreatedAt:            now.UTC(),
	}
	s.agentKeys[keyID] = rec
	s.agentsByID[agentID].RequireEd25519 = true
	copied := *rec
	copied.PublicKeyBytes = append([]byte(nil), rec.PublicKeyBytes...)
	return &copied, nil
}

func (s *Store) RotateAgentKey(_ context.Context, agentID, oldKeyID, newKeyID string, newPub ed25519.PublicKey, now time.Time) (*AgentKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[agentID]; !exists {
		return nil, ErrAgentNotFound
	}
	oldKey, exists := s.agentKeys[oldKeyID]
	if !exists || oldKey.AgentID != agentID {
		return nil, ErrAgentKeyNotFound
	}
	if oldKey.Status != "ACTIVE" {
		return nil, ErrAgentKeyRevoked
	}
	if _, dup := s.agentKeys[newKeyID]; dup {
		return nil, ErrAgentKeyAlreadyExists
	}
	pubCopy := append([]byte(nil), newPub...)
	fp := sha256.Sum256(pubCopy)
	for _, k := range s.agentKeys {
		if k.PublicKeyFingerprint == fp {
			return nil, ErrAgentKeyAlreadyExists
		}
	}
	ts := now.UTC()
	oldKey.Status = "REVOKED"
	oldKey.RotatedAt = &ts
	oldKey.RevokedAt = &ts
	oldKey.RevokeReason = "rotated"

	rec := &AgentKeyRecord{
		KeyID:                newKeyID,
		AgentID:              agentID,
		KeyVersion:           s.nextAgentKeyVersionLocked(agentID),
		Algorithm:            "ED25519",
		PublicKeyBytes:       pubCopy,
		PublicKeyFingerprint: fp,
		Status:               "ACTIVE",
		CreatedAt:            ts,
	}
	s.agentKeys[newKeyID] = rec
	s.agentsByID[agentID].RequireEd25519 = true
	copied := *rec
	copied.PublicKeyBytes = append([]byte(nil), rec.PublicKeyBytes...)
	return &copied, nil
}

func (s *Store) RevokeAgentKey(_ context.Context, agentID, keyID, reason string, now time.Time) (*AgentKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[agentID]; !exists {
		return nil, ErrAgentNotFound
	}
	rec, exists := s.agentKeys[keyID]
	if !exists || rec.AgentID != agentID {
		return nil, ErrAgentKeyNotFound
	}
	ts := now.UTC()
	rec.Status = "REVOKED"
	rec.RevokedAt = &ts
	rec.RevokeReason = strings.TrimSpace(reason)
	copied := *rec
	copied.PublicKeyBytes = append([]byte(nil), rec.PublicKeyBytes...)
	return &copied, nil
}

func (s *Store) ConsumeAgentNonce(_ context.Context, rec NonceRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := memNonceKey{AgentID: rec.AgentID, Nonce: rec.Nonce}
	if _, exists := s.agentNonces[k]; exists {
		return false, nil
	}
	s.agentNonces[k] = rec
	return true, nil
}

// GrantCapability creates or replaces an explicit Mission-bound capability grant.
func (s *Store) GrantCapability(agentID, missionID, scope string, expiresInSecs *int64, now time.Time) (*CapabilityGrant, error) {
	if !validIDPattern.MatchString(agentID) {
		return nil, ErrInvalidAgentID
	}
	if !validIDPattern.MatchString(missionID) {
		return nil, ErrInvalidMissionID
	}
	if scope != CapabilityPaymentsCreate {
		return nil, ErrInvalidCapability
	}
	var expiresAt *time.Time
	if expiresInSecs != nil {
		if *expiresInSecs <= 0 || *expiresInSecs > maxGrantTTLSeconds {
			return nil, ErrInvalidExpiry
		}
		t := now.UTC().Add(time.Duration(*expiresInSecs) * time.Second)
		expiresAt = &t
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[agentID]; !exists {
		return nil, ErrAgentNotFound
	}
	s.grantCounter++
	grant := &CapabilityGrant{
		GrantID:   fmt.Sprintf("GRT_%06d", s.grantCounter),
		AgentID:   agentID,
		MissionID: missionID,
		Scope:     scope,
		IssuedAt:  now.UTC(),
		ExpiresAt: expiresAt,
		Revoked:   false,
	}
	s.grants[grantKey{AgentID: agentID, MissionID: missionID, Scope: scope}] = grant
	copied := *grant
	return &copied, nil
}

// RevokeCapability revokes an existing capability grant for (agentID, missionID, scope).
func (s *Store) RevokeCapability(agentID, missionID, scope, reason string, now time.Time) (*CapabilityGrant, error) {
	if !validIDPattern.MatchString(agentID) {
		return nil, ErrInvalidAgentID
	}
	if !validIDPattern.MatchString(missionID) {
		return nil, ErrInvalidMissionID
	}
	if scope != CapabilityPaymentsCreate {
		return nil, ErrInvalidCapability
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.agentsByID[agentID]; !exists {
		return nil, ErrAgentNotFound
	}
	key := grantKey{AgentID: agentID, MissionID: missionID, Scope: scope}
	grant, exists := s.grants[key]
	if !exists {
		return nil, ErrGrantNotFound
	}
	revokedAt := now.UTC()
	grant.Revoked = true
	grant.RevokedAt = &revokedAt
	grant.RevokeReason = strings.TrimSpace(reason)
	copied := *grant
	return &copied, nil
}

// CheckCapability verifies that (agentID, missionID, scope) has an active, non-revoked, non-expired grant.
func (s *Store) CheckCapability(agentID, missionID, scope string, now time.Time) *CapabilityError {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.agentsByID[agentID]; !exists {
		return &CapabilityError{Code: "AGENT_NOT_REGISTERED", Message: "agent is not registered"}
	}
	key := grantKey{AgentID: agentID, MissionID: missionID, Scope: scope}
	grant, exists := s.grants[key]
	if !exists {
		for k, g := range s.grants {
			if k.AgentID == agentID && k.Scope == scope && !g.Revoked {
				return &CapabilityError{
					Code:    "CAPABILITY_MISSION_MISMATCH",
					Message: fmt.Sprintf("agent '%s' has no '%s' grant bound to mission '%s'", agentID, scope, missionID),
				}
			}
		}
		return &CapabilityError{
			Code:    "CAPABILITY_NOT_GRANTED",
			Message: fmt.Sprintf("agent '%s' lacks required capability '%s' for mission '%s'", agentID, scope, missionID),
		}
	}
	if grant.Revoked {
		return &CapabilityError{
			Code:    "CAPABILITY_REVOKED",
			Message: fmt.Sprintf("capability '%s' for mission '%s' has been revoked", scope, missionID),
		}
	}
	if grant.ExpiresAt != nil && !now.UTC().Before(*grant.ExpiresAt) {
		return &CapabilityError{
			Code:    "CAPABILITY_EXPIRED",
			Message: fmt.Sprintf("capability '%s' for mission '%s' has expired", scope, missionID),
		}
	}
	return nil
}

func (s *Store) RecordAuthorizedTx(txID, agentID, missionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.txOwners[txID]; !exists {
		s.txOwners[txID] = TxOwnership{AgentID: agentID, MissionID: missionID}
	}
}

func (s *Store) LookupAuthorizedTx(txID string) (TxOwnership, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner, ok := s.txOwners[txID]
	return owner, ok
}

func (s *Store) CreateOrGetUserForRegistration(_ context.Context, username, displayName string, now time.Time) (*UserRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if uid, exists := s.userIDByName[username]; exists {
		u := *s.usersByID[uid]
		u.WebAuthnUserHandle = append([]byte(nil), u.WebAuthnUserHandle...)
		return &u, nil
	}
	uid, err := generateUUIDv4()
	if err != nil {
		return nil, err
	}
	handle := make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return nil, err
	}
	ts := now.UTC()
	u := &UserRecord{
		ID:                 uid,
		Username:           username,
		DisplayName:        displayName,
		WebAuthnUserHandle: handle,
		Status:             "ACTIVE",
		CreatedAt:          ts,
		UpdatedAt:          ts,
	}
	s.usersByID[uid] = u
	s.userIDByName[username] = uid
	copied := *u
	copied.WebAuthnUserHandle = append([]byte(nil), u.WebAuthnUserHandle...)
	return &copied, nil
}

func (s *Store) GetUserByUsername(_ context.Context, username string) (*UserRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	uid, exists := s.userIDByName[username]
	if !exists {
		return nil, ErrUserNotFound
	}
	u := *s.usersByID[uid]
	u.WebAuthnUserHandle = append([]byte(nil), u.WebAuthnUserHandle...)
	return &u, nil
}

func (s *Store) GetUserByID(_ context.Context, userID string) (*UserRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, exists := s.usersByID[userID]
	if !exists {
		return nil, ErrUserNotFound
	}
	copied := *u
	copied.WebAuthnUserHandle = append([]byte(nil), u.WebAuthnUserHandle...)
	return &copied, nil
}

func (s *Store) SaveWebAuthnChallenge(_ context.Context, rec WebAuthnChallengeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := rec
	copied.EncryptedSessionData = append([]byte(nil), rec.EncryptedSessionData...)
	s.challengesByID[rec.ID] = &copied
	return nil
}

func (s *Store) ConsumeWebAuthnChallenge(_ context.Context, challengeID, ceremonyType string, now time.Time) (*WebAuthnChallengeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, exists := s.challengesByID[challengeID]
	if !exists || rec.CeremonyType != ceremonyType {
		return nil, ErrChallengeNotFound
	}
	if rec.ConsumedAt != nil {
		return nil, ErrChallengeConsumed
	}
	if !now.UTC().Before(rec.ExpiresAt) {
		return nil, ErrChallengeExpired
	}
	ts := now.UTC()
	rec.ConsumedAt = &ts
	copied := *rec
	copied.EncryptedSessionData = append([]byte(nil), rec.EncryptedSessionData...)
	return &copied, nil
}

func (s *Store) CountWebAuthnCredentials(_ context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.credsByID), nil
}

func (s *Store) CreateBootstrapWebAuthnCredential(_ context.Context, rec WebAuthnCredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.credsByID) > 0 {
		return ErrRegistrationClosed
	}
	if _, ok := s.usersByID[rec.UserID]; !ok {
		return ErrUserNotFound
	}
	copied := rec
	copied.CredentialID = append([]byte(nil), rec.CredentialID...)
	copied.PublicKeyCOSE = append([]byte(nil), rec.PublicKeyCOSE...)
	copied.AAGUID = append([]byte(nil), rec.AAGUID...)
	copied.Transports = append([]string(nil), rec.Transports...)
	s.credsByID[rec.ID] = &copied
	return nil
}

func (s *Store) CreateWebAuthnCredential(_ context.Context, rec WebAuthnCredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.credsByID[rec.ID]; exists {
		return ErrConflict
	}
	for _, existing := range s.credsByID {
		if bytes.Equal(existing.CredentialID, rec.CredentialID) {
			return ErrConflict
		}
	}
	copied := rec
	copied.CredentialID = append([]byte(nil), rec.CredentialID...)
	copied.PublicKeyCOSE = append([]byte(nil), rec.PublicKeyCOSE...)
	copied.AAGUID = append([]byte(nil), rec.AAGUID...)
	copied.Transports = append([]string(nil), rec.Transports...)
	s.credsByID[rec.ID] = &copied
	return nil
}

func (s *Store) ListActiveWebAuthnCredentials(_ context.Context, userID string) ([]WebAuthnCredentialRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []WebAuthnCredentialRecord
	for _, c := range s.credsByID {
		if c.UserID == userID && c.Status == "ACTIVE" {
			copied := *c
			copied.CredentialID = append([]byte(nil), c.CredentialID...)
			copied.PublicKeyCOSE = append([]byte(nil), c.PublicKeyCOSE...)
			copied.AAGUID = append([]byte(nil), c.AAGUID...)
			copied.Transports = append([]string(nil), c.Transports...)
			out = append(out, copied)
		}
	}
	return out, nil
}

func (s *Store) UpdateWebAuthnCredentialAfterLogin(_ context.Context, credID string, signCount uint32, backupEligible, backupState, userVerified bool, usedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, exists := s.credsByID[credID]
	if !exists {
		return ErrCredentialNotFound
	}
	if c.Status != "ACTIVE" {
		return ErrCredentialRevoked
	}
	ts := usedAt.UTC()
	c.SignCount = signCount
	c.BackupEligible = backupEligible
	c.BackupState = backupState
	c.UserVerified = userVerified
	c.LastUsedAt = &ts
	return nil
}

func (s *Store) RevokeWebAuthnCredential(_ context.Context, userID, credID, reason string, now time.Time) (*WebAuthnCredentialRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, exists := s.credsByID[credID]
	if !exists || c.UserID != userID {
		return nil, ErrCredentialNotFound
	}
	ts := now.UTC()
	c.Status = "REVOKED"
	c.RevokedAt = &ts
	c.RevokeReason = strings.TrimSpace(reason)
	copied := *c
	copied.CredentialID = append([]byte(nil), c.CredentialID...)
	copied.PublicKeyCOSE = append([]byte(nil), c.PublicKeyCOSE...)
	return &copied, nil
}

func (s *Store) CreateUserSession(_ context.Context, params CreateSessionParams) (*SessionView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, exists := s.usersByID[params.UserID]
	if !exists {
		return nil, ErrUserNotFound
	}
	if params.RotateOldSessionID != nil {
		if old, ok := s.sessionsByID[*params.RotateOldSessionID]; ok && old.UserID == params.UserID && old.RevokedAt == nil {
			ts := params.CreatedAt.UTC()
			old.RevokedAt = &ts
			old.RevokeReason = "rotated"
		}
	}
	ms := &memSession{
		ID:                   params.SessionID,
		UserID:               params.UserID,
		TokenHash:            params.TokenHash,
		AuthMethod:           params.AuthMethod,
		WebAuthnCredentialID: params.WebAuthnCredentialID,
		CreatedAt:            params.CreatedAt.UTC(),
		ExpiresAt:            params.ExpiresAt.UTC(),
	}
	s.sessionsByID[ms.ID] = ms
	s.sessionIDByHash[ms.TokenHash] = ms.ID
	return &SessionView{
		SessionID:            ms.ID,
		UserID:               u.ID,
		Username:             u.Username,
		DisplayName:          u.DisplayName,
		AuthMethod:           ms.AuthMethod,
		WebAuthnCredentialID: ms.WebAuthnCredentialID,
		CreatedAt:            ms.CreatedAt,
		ExpiresAt:            ms.ExpiresAt,
	}, nil
}

func (s *Store) AuthenticateUserSession(_ context.Context, tokenHash [32]byte, now time.Time) (*AuthenticatedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sessID, exists := s.sessionIDByHash[tokenHash]
	if !exists {
		return nil, ErrSessionNotFound
	}
	ms := s.sessionsByID[sessID]
	if !constantTimeHashEqual(ms.TokenHash, tokenHash) {
		return nil, ErrSessionNotFound
	}
	if ms.RevokedAt != nil {
		return nil, ErrSessionRevoked
	}
	if !now.UTC().Before(ms.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	u, ok := s.usersByID[ms.UserID]
	if !ok || u.Status != "ACTIVE" {
		return nil, ErrForbidden
	}
	return &AuthenticatedSession{
		Session: SessionView{
			SessionID:            ms.ID,
			UserID:               u.ID,
			Username:             u.Username,
			DisplayName:          u.DisplayName,
			AuthMethod:           ms.AuthMethod,
			WebAuthnCredentialID: ms.WebAuthnCredentialID,
			CreatedAt:            ms.CreatedAt,
			ExpiresAt:            ms.ExpiresAt,
		},
		User: *u,
	}, nil
}

func (s *Store) RotateUserSession(ctx context.Context, oldSessionID, newSessionID string, newTokenHash [32]byte, now, newExpiresAt time.Time) (*SessionView, error) {
	s.mu.Lock()
	old, exists := s.sessionsByID[oldSessionID]
	if !exists {
		s.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	if old.RevokedAt != nil {
		s.mu.Unlock()
		return nil, ErrSessionRevoked
	}
	userID := old.UserID
	authMethod := old.AuthMethod
	credID := old.WebAuthnCredentialID
	s.mu.Unlock()
	return s.CreateUserSession(ctx, CreateSessionParams{
		SessionID:            newSessionID,
		UserID:               userID,
		TokenHash:            newTokenHash,
		AuthMethod:           authMethod,
		WebAuthnCredentialID: credID,
		RotateOldSessionID:   &oldSessionID,
		CreatedAt:            now,
		ExpiresAt:            newExpiresAt,
	})
}

func (s *Store) RevokeUserSession(_ context.Context, sessionID, userID, reason string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ms, exists := s.sessionsByID[sessionID]
	if !exists || ms.UserID != userID {
		return ErrSessionNotFound
	}
	ts := now.UTC()
	ms.RevokedAt = &ts
	ms.RevokeReason = strings.TrimSpace(reason)
	return nil
}

func (s *Store) UpsertKeyMetadata(_ context.Context, meta KeyMetadataRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyMeta[meta.KeyID] = meta
	return nil
}

func (s *Store) HealthCheck(_ context.Context) (string, error) {
	return "not_configured", nil
}
