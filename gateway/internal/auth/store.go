package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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

// AgentRecord stores registered agent metadata and the SHA-256 hash of its credential.
// Raw bearer credentials are never persisted in the store.
type AgentRecord struct {
	AgentID               string
	DisplayName           string
	RequestedCapabilities []string
	TokenHash             [32]byte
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

// Store is the in-memory Phase 2 registry for admin auth, agent credentials (hashed),
// Mission-bound capability grants, and authorized transaction ownership.
//
// Prototype limitation: all state is in-memory and resets on process restart.
type Store struct {
	mu             sync.RWMutex
	adminTokenHash [32]byte
	agentsByID     map[string]*AgentRecord
	agentIDByHash  map[[32]byte]string
	grants         map[grantKey]*CapabilityGrant
	txOwners       map[string]TxOwnership
	grantCounter   uint64
}

// NewStore creates a new in-memory Store protected by the given non-empty admin token.
func NewStore(adminToken string) (*Store, error) {
	if strings.TrimSpace(adminToken) == "" {
		return nil, ErrEmptyAdminToken
	}
	return &Store{
		adminTokenHash: hashToken(adminToken),
		agentsByID:     make(map[string]*AgentRecord),
		agentIDByHash:  make(map[[32]byte]string),
		grants:         make(map[grantKey]*CapabilityGrant),
		txOwners:       make(map[string]TxOwnership),
	}, nil
}

func hashToken(raw string) [32]byte {
	return sha256.Sum256([]byte(raw))
}

func constantTimeHashEqual(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// GenerateAgentToken creates a cryptographically random bearer token and its SHA-256 hash.
func GenerateAgentToken() (string, [32]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate random token: %w", err)
	}
	raw := "pg_agent_" + base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashToken(raw), nil
}

// VerifyAdmin validates an administrative bearer token in constant time.
// If the token is not the admin token, isKnownAgent indicates whether it matches
// a registered agent so callers can distinguish 403 Forbidden from 401 Unauthorized.
func (s *Store) VerifyAdmin(rawToken string) (isAdmin bool, isKnownAgent bool) {
	if rawToken == "" {
		return false, false
	}
	presented := hashToken(rawToken)
	s.mu.RLock()
	defer s.mu.RUnlock()

	if constantTimeHashEqual(presented, s.adminTokenHash) {
		return true, false
	}
	if agentID, ok := s.agentIDByHash[presented]; ok {
		if rec, exists := s.agentsByID[agentID]; exists && constantTimeHashEqual(presented, rec.TokenHash) {
			return false, true
		}
	}
	return false, false
}

// AuthenticateAgent resolves a bearer token strictly server-side from the registry.
// Admin tokens are explicitly rejected as agent credentials.
func (s *Store) AuthenticateAgent(rawToken string) (agentID string, isAdmin bool, ok bool) {
	if rawToken == "" {
		return "", false, false
	}
	presented := hashToken(rawToken)
	s.mu.RLock()
	defer s.mu.RUnlock()

	if constantTimeHashEqual(presented, s.adminTokenHash) {
		return "", true, false
	}
	id, exists := s.agentIDByHash[presented]
	if !exists {
		return "", false, false
	}
	rec, recExists := s.agentsByID[id]
	if !recExists || !constantTimeHashEqual(presented, rec.TokenHash) {
		return "", false, false
	}
	return rec.AgentID, false, true
}

// ValidateNewAgent checks agent registration parameters without mutating the store.
func (s *Store) ValidateNewAgent(agentID, displayName string, requestedCaps []string) error {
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

// CommitAgent inserts a validated agent record after Rust worker registration succeeds.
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
		DisplayName:           record.DisplayName,
		RequestedCapabilities: copyCaps,
		TokenHash:             record.TokenHash,
		RegisteredAt:          record.RegisteredAt,
	}
	s.agentsByID[stored.AgentID] = stored
	s.agentIDByHash[stored.TokenHash] = stored.AgentID
	return nil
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

// CheckCapability verifies that (agentID, missionID, scope) has an active, non-revoked,
// non-expired grant using exclusive expiry semantics (!now.Before(*ExpiresAt)).
func (s *Store) CheckCapability(agentID, missionID, scope string, now time.Time) *CapabilityError {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, exists := s.agentsByID[agentID]; !exists {
		return &CapabilityError{
			Code:    "AGENT_NOT_REGISTERED",
			Message: "agent is not registered",
		}
	}

	key := grantKey{AgentID: agentID, MissionID: missionID, Scope: scope}
	grant, exists := s.grants[key]
	if !exists {
		hasOtherMission := false
		for k, g := range s.grants {
			if k.AgentID == agentID && k.Scope == scope && !g.Revoked {
				hasOtherMission = true
				break
			}
		}
		if hasOtherMission {
			return &CapabilityError{
				Code:    "CAPABILITY_MISSION_MISMATCH",
				Message: fmt.Sprintf("agent '%s' has no '%s' grant bound to mission '%s'", agentID, scope, missionID),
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

// RecordAuthorizedTx records ownership of an authorized tx_id returned by Rust ALLOW.
func (s *Store) RecordAuthorizedTx(txID, agentID, missionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.txOwners[txID]; !exists {
		s.txOwners[txID] = TxOwnership{
			AgentID:   agentID,
			MissionID: missionID,
		}
	}
}

// LookupAuthorizedTx retrieves the owning agent and Mission of a recorded tx_id.
func (s *Store) LookupAuthorizedTx(txID string) (TxOwnership, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner, ok := s.txOwners[txID]
	return owner, ok
}
