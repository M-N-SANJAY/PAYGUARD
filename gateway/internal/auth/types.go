package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrUserNotFound          = errors.New("user not found")
	ErrSessionNotFound       = errors.New("session not found")
	ErrSessionExpired        = errors.New("session expired")
	ErrSessionRevoked        = errors.New("session revoked")
	ErrChallengeNotFound     = errors.New("webauthn challenge not found")
	ErrChallengeExpired      = errors.New("webauthn challenge expired")
	ErrChallengeConsumed     = errors.New("webauthn challenge already consumed")
	ErrCredentialNotFound    = errors.New("webauthn credential not found")
	ErrCredentialRevoked     = errors.New("webauthn credential revoked")
	ErrAgentKeyNotFound      = errors.New("agent key not found")
	ErrAgentKeyRevoked       = errors.New("agent key revoked")
	ErrAgentKeyAlreadyExists = errors.New("agent key already exists")
	ErrNonceReplay           = errors.New("agent request nonce already consumed")
	ErrMissionHoldRejected   = errors.New("atomic mission hold rejected")
	ErrConflict              = errors.New("resource conflict")
	ErrForbidden             = errors.New("forbidden")
	ErrRegistrationClosed    = errors.New("initial account registration is closed")
)

// KeyMetadataRecord stores non-secret server cryptographic key metadata.
type KeyMetadataRecord struct {
	KeyID                   string
	Purpose                 string
	KeyVersion              uint32
	Algorithm               string
	PublicFingerprintSHA256 [32]byte
	Status                  string // ACTIVE | RETIRED | REVOKED
	ActivatedAt             *time.Time
}

// UserRecord represents an authenticated human owner (strictly separate from agents).
type UserRecord struct {
	ID                 string    `json:"id"`
	Username           string    `json:"username"`
	DisplayName        string    `json:"display_name"`
	WebAuthnUserHandle []byte    `json:"-"`
	Status             string    `json:"status"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// WebAuthnCredentialRecord stores a registered passkey public credential (no private material).
type WebAuthnCredentialRecord struct {
	ID              string     `json:"id"`
	UserID          string     `json:"user_id"`
	CredentialID    []byte     `json:"-"`
	PublicKeyCOSE   []byte     `json:"-"`
	AttestationType string     `json:"attestation_type"`
	AAGUID          []byte     `json:"-"`
	SignCount       uint32     `json:"sign_count"`
	Transports      []string   `json:"transports"`
	BackupEligible  bool       `json:"backup_eligible"`
	BackupState     bool       `json:"backup_state"`
	UserVerified    bool       `json:"user_verified"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	RevokeReason    string     `json:"revoke_reason,omitempty"`
}

// WebAuthnChallengeRecord stores encrypted ceremony state and SHA-256 challenge hash.
type WebAuthnChallengeRecord struct {
	ID                   string
	UserID               string
	CeremonyType         string // REGISTRATION | AUTHENTICATION
	ChallengeHash        [32]byte
	EncryptedSessionData []byte
	SessionDataNonce     [12]byte
	EncryptionKeyID      string
	EncryptionKeyVersion uint32
	RPID                 string
	CreatedAt            time.Time
	ExpiresAt            time.Time
	ConsumedAt           *time.Time
}

// SessionView is the safe public representation of an active user session (never includes token hash).
type SessionView struct {
	SessionID            string    `json:"session_id"`
	UserID               string    `json:"user_id"`
	Username             string    `json:"username"`
	DisplayName          string    `json:"display_name"`
	AuthMethod           string    `json:"auth_method"`
	WebAuthnCredentialID *string   `json:"webauthn_credential_id,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

// AuthenticatedSession binds a verified server-side session to its active human user.
type AuthenticatedSession struct {
	Session SessionView
	User    UserRecord
}

// CreateSessionParams creates a cookie-less user session storing only token_hash.
type CreateSessionParams struct {
	SessionID            string
	UserID               string
	TokenHash            [32]byte
	AuthMethod           string
	WebAuthnCredentialID *string
	RotateOldSessionID   *string
	CreatedAt            time.Time
	ExpiresAt            time.Time
}

// AgentKeyRecord stores an agent's registered Ed25519 public key (never private keys).
type AgentKeyRecord struct {
	KeyID                string     `json:"key_id"`
	AgentID              string     `json:"agent_id"`
	KeyVersion           uint32     `json:"key_version"`
	Algorithm            string     `json:"algorithm"`
	PublicKeyBytes       []byte     `json:"-"`
	PublicKeyFingerprint [32]byte   `json:"-"`
	Status               string     `json:"status"`
	CreatedAt            time.Time  `json:"created_at"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	RotatedAt            *time.Time `json:"rotated_at,omitempty"`
	RevokedAt            *time.Time `json:"revoked_at,omitempty"`
	RevokeReason         string     `json:"revoke_reason,omitempty"`
}

// AgentIdentity summarizes a registered agent record returned during authentication.
type AgentIdentity struct {
	AgentID        string
	OwnerUserID    *string
	DisplayName    string
	RequireEd25519 bool
	AP2PublicJWK   json.RawMessage
	Status         string
}

// RegisterAgentParams registers an agent with optional Ed25519 public key and optional dev bearer hash.
type RegisterAgentParams struct {
	AgentID               string
	OwnerUserID           *string
	DisplayName           string
	RequestedCapabilities []string
	TokenHash             *[32]byte
	RequireEd25519        bool
	AP2PublicJWK          json.RawMessage
	InitialKeyID          string
	InitialPublicKey      ed25519.PublicKey
	RegisteredAt          time.Time
}

// NonceRecord binds a single-use Ed25519 request nonce to its request parameters.
type NonceRecord struct {
	AgentID          string
	KeyID            string
	Nonce            string
	HTTPMethod       string
	RequestPath      string
	BodySHA256       [32]byte
	RequestTimestamp time.Time
	ExpiresAt        time.Time
}

// MissionRecord defines the persisted Mission parameters for Batch 2-ready atomic holds.
type MissionRecord struct {
	MissionID                       string
	OwnerUserID                     string
	AgentID                         string
	Purpose                         string
	CurrentVersion                  int64
	Status                          string
	Currency                        string
	MaxItemPricePaise               int64
	MaxTotalPaise                   int64
	SpentPaise                      int64
	HeldPaise                       int64
	MaxQtyPerTx                     int32
	MaxTotalQty                     int32
	QtyBought                       int32
	QtyHeld                         int32
	VerifiedMerchantsOnly           bool
	FirstTimeMerchantRequiresApprov bool
	MaxPriceDriftBps                int32
	FeePolicy                       string
	VelocityWindowSecs              int32
	VelocityAskAfter                int32
	VelocityBlockAfter              int32
	ValidFrom                       time.Time
	ExpiresAt                       time.Time
	PermitTTLSecs                   int32
	RequireAP2Evidence              bool
}

// MissionVersionRecord records a canonical immutable snapshot of a Mission version.
type MissionVersionRecord struct {
	MissionID             string
	Version               int64
	CanonicalMissionJSON  []byte
	CanonicalDigestSHA256 [32]byte
	ApprovalHMAC          *[32]byte
	ApprovalKeyID         *string
	ApprovedByUserID      *string
	ApprovedBySessionID   *string
	ApprovedAt            *time.Time
}

// AtomicHoldAndPermitParams carries all writes executed inside one atomic PostgreSQL transaction.
type AtomicHoldAndPermitParams struct {
	AttemptID                string
	TxID                     string
	AgentID                  string
	IdempotencyKey           string
	RequestFingerprintSHA256 [32]byte
	MissionID                string
	MissionVersion           int64
	MerchantID               string
	PayeeID                  string
	OrderID                  *string
	CheckoutHash             string
	AmountPaise              int64
	Quantity                 int32
	Currency                 string
	AP2ClosedLeafHash        *string
	PermitID                 string
	PermitCanonicalDigest    [32]byte
	PermitHMACTag            [32]byte
	PermitSigningKeyID       string
	Now                      time.Time
	PermitExpiresAt          time.Time
	AuditEventID             string
	AuditEventType           string
	AuditEventJSON           []byte
	AuditPrevHash            [32]byte
	AuditCurrHash            [32]byte
	ReasonCodes              []string
}

// Backend abstracts persistent PostgreSQL and in-memory auth/state storage.
type Backend interface {
	VerifyAdmin(rawToken string) (isAdmin bool, isNonAdminPrincipal bool)
	AuthenticateAgentBearer(ctx context.Context, rawToken string) (agent *AgentIdentity, isNonAgentPrincipal bool, errCode string, ok bool)
	ValidateNewAgent(ctx context.Context, agentID, displayName string, requestedCaps []string) error
	RegisterAgent(ctx context.Context, params RegisterAgentParams) (*AgentRecord, *AgentKeyRecord, error)
	GetAgentAndKey(ctx context.Context, agentID, keyID string) (*AgentIdentity, *AgentKeyRecord, error)
	AddAgentKey(ctx context.Context, agentID, keyID string, pub ed25519.PublicKey, now time.Time) (*AgentKeyRecord, error)
	RotateAgentKey(ctx context.Context, agentID, oldKeyID, newKeyID string, newPub ed25519.PublicKey, now time.Time) (*AgentKeyRecord, error)
	RevokeAgentKey(ctx context.Context, agentID, keyID, reason string, now time.Time) (*AgentKeyRecord, error)
	ConsumeAgentNonce(ctx context.Context, rec NonceRecord) (bool, error)

	GrantCapability(agentID, missionID, scope string, expiresInSecs *int64, now time.Time) (*CapabilityGrant, error)
	RevokeCapability(agentID, missionID, scope, reason string, now time.Time) (*CapabilityGrant, error)
	CheckCapability(agentID, missionID, scope string, now time.Time) *CapabilityError
	RecordAuthorizedTx(txID, agentID, missionID string)
	LookupAuthorizedTx(txID string) (TxOwnership, bool)

	CreateOrGetUserForRegistration(ctx context.Context, username, displayName string, now time.Time) (*UserRecord, error)
	GetUserByUsername(ctx context.Context, username string) (*UserRecord, error)
	GetUserByID(ctx context.Context, userID string) (*UserRecord, error)
	SaveWebAuthnChallenge(ctx context.Context, rec WebAuthnChallengeRecord) error
	ConsumeWebAuthnChallenge(ctx context.Context, challengeID, ceremonyType string, now time.Time) (*WebAuthnChallengeRecord, error)
	CountWebAuthnCredentials(ctx context.Context) (int, error)
	CreateBootstrapWebAuthnCredential(ctx context.Context, rec WebAuthnCredentialRecord) error
	CreateWebAuthnCredential(ctx context.Context, rec WebAuthnCredentialRecord) error
	ListActiveWebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredentialRecord, error)
	UpdateWebAuthnCredentialAfterLogin(ctx context.Context, credID string, signCount uint32, backupEligible, backupState, userVerified bool, usedAt time.Time) error
	RevokeWebAuthnCredential(ctx context.Context, userID, credID, reason string, now time.Time) (*WebAuthnCredentialRecord, error)

	CreateUserSession(ctx context.Context, params CreateSessionParams) (*SessionView, error)
	AuthenticateUserSession(ctx context.Context, tokenHash [32]byte, now time.Time) (*AuthenticatedSession, error)
	RotateUserSession(ctx context.Context, oldSessionID, newSessionID string, newTokenHash [32]byte, now, newExpiresAt time.Time) (*SessionView, error)
	RevokeUserSession(ctx context.Context, sessionID, userID, reason string, now time.Time) error

	UpsertKeyMetadata(ctx context.Context, meta KeyMetadataRecord) error
	HealthCheck(ctx context.Context) (string, error)
}
