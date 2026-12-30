package webauthn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
)

const (
	defaultDevRPID        = "localhost"
	defaultDevDisplayName = "PAYGUARD"
	defaultSessionTTLSecs = 600
	minSessionTTLSecs     = 60
	maxSessionTTLSecs     = 3600
	defaultChalTTLSecs    = 180
	minChalTTLSecs        = 30
	maxChalTTLSecs        = 600

	aadRecordTypeChallenge = "webauthn_challenge"
)

var (
	validUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{3,128}$`)

	ErrInvalidConfig              = errors.New("invalid WebAuthn configuration")
	ErrInvalidUsername            = errors.New("username must match ^[A-Za-z0-9._@-]{3,128}$")
	ErrInvalidDisplayName         = errors.New("display_name must be 1..128 characters")
	ErrInvalidChallengeID         = errors.New("challenge_id must be non-empty")
	ErrRelyingPartyMismatch       = errors.New("webauthn relying party ID mismatch")
	ErrAuthenticatorCloneDetected = errors.New("authenticator clone warning detected")
	ErrEmptySessionToken          = errors.New("session bearer token is required")
)

// Config configures the WebAuthn/passkey Relying Party and short-lived cookie-less bearer sessions.
type Config struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
	SessionTTL    time.Duration
	ChallengeTTL  time.Duration
}

// ConfigFromEnv loads and strictly validates WebAuthn settings from environment variables.
// Production mode fails closed when RP ID or origins are missing or use insecure non-loopback HTTP.
func ConfigFromEnv(mode crypto.RuntimeMode) (Config, error) {
	rpID := strings.TrimSpace(os.Getenv("PAYGUARD_WEBAUTHN_RP_ID"))
	displayName := strings.TrimSpace(os.Getenv("PAYGUARD_WEBAUTHN_RP_DISPLAY_NAME"))
	originsRaw := strings.TrimSpace(os.Getenv("PAYGUARD_WEBAUTHN_RP_ORIGINS"))

	if displayName == "" {
		displayName = defaultDevDisplayName
	}

	var origins []string
	if originsRaw != "" {
		for _, part := range strings.Split(originsRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				origins = append(origins, trimmed)
			}
		}
	}

	if mode != crypto.ModeProduction {
		if rpID == "" {
			rpID = defaultDevRPID
		}
		if len(origins) == 0 {
			origins = []string{"http://localhost:5173", "http://127.0.0.1:5173"}
		}
	} else {
		if rpID == "" {
			return Config{}, fmt.Errorf("%w: PAYGUARD_WEBAUTHN_RP_ID is required in production mode", ErrInvalidConfig)
		}
		if len(origins) == 0 {
			return Config{}, fmt.Errorf("%w: PAYGUARD_WEBAUTHN_RP_ORIGINS is required in production mode", ErrInvalidConfig)
		}
	}

	sessionSecs := defaultSessionTTLSecs
	if raw := strings.TrimSpace(os.Getenv("PAYGUARD_SESSION_TTL_SECS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid PAYGUARD_SESSION_TTL_SECS", ErrInvalidConfig)
		}
		sessionSecs = v
	}
	chalSecs := defaultChalTTLSecs
	if raw := strings.TrimSpace(os.Getenv("PAYGUARD_WEBAUTHN_CHALLENGE_TTL_SECS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid PAYGUARD_WEBAUTHN_CHALLENGE_TTL_SECS", ErrInvalidConfig)
		}
		chalSecs = v
	}

	cfg := Config{
		RPID:          rpID,
		RPDisplayName: displayName,
		RPOrigins:     origins,
		SessionTTL:    time.Duration(sessionSecs) * time.Second,
		ChallengeTTL:  time.Duration(chalSecs) * time.Second,
	}
	if err := cfg.Validate(mode); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces RP ID, origin, and TTL bounds.
func (c Config) Validate(mode crypto.RuntimeMode) error {
	if strings.TrimSpace(c.RPID) == "" {
		return fmt.Errorf("%w: rp_id must be non-empty", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.RPDisplayName) == "" {
		return fmt.Errorf("%w: rp_display_name must be non-empty", ErrInvalidConfig)
	}
	if len(c.RPOrigins) == 0 {
		return fmt.Errorf("%w: at least one rp_origin is required", ErrInvalidConfig)
	}
	for _, origin := range c.RPOrigins {
		if strings.Contains(origin, "*") {
			return fmt.Errorf("%w: wildcard origin %q is forbidden", ErrInvalidConfig, origin)
		}
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			return fmt.Errorf("%w: invalid origin URL %q", ErrInvalidConfig, origin)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("%w: origin %q must use http or https scheme", ErrInvalidConfig, origin)
		}
		host := strings.ToLower(u.Hostname())
		if mode == crypto.ModeProduction && scheme != "https" && host != "localhost" && host != "127.0.0.1" {
			return fmt.Errorf("%w: production origin %q must use https", ErrInvalidConfig, origin)
		}
	}
	if c.SessionTTL < minSessionTTLSecs*time.Second || c.SessionTTL > maxSessionTTLSecs*time.Second {
		return fmt.Errorf("%w: session TTL must be between %ds and %ds", ErrInvalidConfig, minSessionTTLSecs, maxSessionTTLSecs)
	}
	if c.ChallengeTTL < minChalTTLSecs*time.Second || c.ChallengeTTL > maxChalTTLSecs*time.Second {
		return fmt.Errorf("%w: challenge TTL must be between %ds and %ds", ErrInvalidConfig, minChalTTLSecs, maxChalTTLSecs)
	}
	return nil
}

// BeginResult returns public WebAuthn ceremony options alongside the single-use challenge ID.
type BeginResult struct {
	ChallengeID string    `json:"challenge_id"`
	ExpiresAt   time.Time `json:"expires_at"`
	Options     any       `json:"options"`
}

// FinishResult returns the verified user, credential ID, session view, and once-only opaque bearer token.
type FinishResult struct {
	User         auth.UserRecord  `json:"user"`
	CredentialID string           `json:"credential_id"`
	Session      auth.SessionView `json:"session"`
	SessionToken string           `json:"session_token"`
}

// EnrollmentStatus reports whether initial owner account enrollment is still open.
type EnrollmentStatus struct {
	Initialized      bool   `json:"initialized"`
	RegistrationOpen bool   `json:"registration_open"`
	RPID             string `json:"rp_id"`
}

// Service implements WebAuthn/passkey registration, authentication, and cookie-less bearer sessions.
type Service struct {
	cfg         Config
	backend     auth.Backend
	km          *crypto.KeyManager
	wa          *gowebauthn.WebAuthn
	bootstrapMu sync.Mutex
	nowFn       func() time.Time
}

// NewService constructs and validates a WebAuthn service.
func NewService(cfg Config, backend auth.Backend, km *crypto.KeyManager) (*Service, error) {
	if backend == nil {
		return nil, fmt.Errorf("%w: backend must not be nil", ErrInvalidConfig)
	}
	if km == nil || km.DataEncryptionKey == nil {
		return nil, fmt.Errorf("%w: key manager with data encryption key is required", ErrInvalidConfig)
	}
	if err := cfg.Validate(km.Mode); err != nil {
		return nil, err
	}
	wa, err := gowebauthn.New(&gowebauthn.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         cfg.RPDisplayName,
		RPOrigins:             cfg.RPOrigins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return &Service{
		cfg:     cfg,
		backend: backend,
		km:      km,
		wa:      wa,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetNowFunc overrides the clock (intended for deterministic tests).
func (s *Service) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.nowFn = fn
	}
}

type webauthnUser struct {
	user  auth.UserRecord
	creds []gowebauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte                           { return u.user.WebAuthnUserHandle }
func (u *webauthnUser) WebAuthnName() string                         { return u.user.Username }
func (u *webauthnUser) WebAuthnDisplayName() string                  { return u.user.DisplayName }
func (u *webauthnUser) WebAuthnCredentials() []gowebauthn.Credential { return u.creds }

func toWebAuthnUser(u auth.UserRecord, records []auth.WebAuthnCredentialRecord) *webauthnUser {
	creds := make([]gowebauthn.Credential, 0, len(records))
	for _, r := range records {
		transports := make([]protocol.AuthenticatorTransport, 0, len(r.Transports))
		for _, t := range r.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		creds = append(creds, gowebauthn.Credential{
			ID:              append([]byte(nil), r.CredentialID...),
			PublicKey:       append([]byte(nil), r.PublicKeyCOSE...),
			AttestationType: r.AttestationType,
			Transport:       transports,
			Flags: gowebauthn.CredentialFlags{
				UserPresent:    true,
				UserVerified:   r.UserVerified,
				BackupEligible: r.BackupEligible,
				BackupState:    r.BackupState,
			},
			Authenticator: gowebauthn.Authenticator{
				AAGUID:    append([]byte(nil), r.AAGUID...),
				SignCount: r.SignCount,
			},
		})
	}
	return &webauthnUser{user: u, creds: creds}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func (s *Service) saveEncryptedChallenge(ctx context.Context, userID, ceremonyType string, sessionData *gowebauthn.SessionData, now time.Time) (string, time.Time, error) {
	challengeID, err := newUUIDv4()
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt := now.Add(s.cfg.ChallengeTTL)
	sessionData.Expires = expiresAt

	sessionJSON, err := json.Marshal(sessionData)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal webauthn session data: %w", err)
	}
	aad := crypto.AADContext{
		RecordType:    aadRecordTypeChallenge,
		RecordID:      challengeID,
		RecordVersion: 1,
	}
	env, err := crypto.Encrypt(s.km.DataEncryptionKey, sessionJSON, aad)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("encrypt webauthn challenge state: %w", err)
	}
	rec := auth.WebAuthnChallengeRecord{
		ID:                   challengeID,
		UserID:               userID,
		CeremonyType:         ceremonyType,
		ChallengeHash:        sha256.Sum256([]byte(sessionData.Challenge)),
		EncryptedSessionData: env.Ciphertext,
		SessionDataNonce:     env.Nonce,
		EncryptionKeyID:      env.KeyID,
		EncryptionKeyVersion: env.KeyVersion,
		RPID:                 s.cfg.RPID,
		CreatedAt:            now,
		ExpiresAt:            expiresAt,
	}
	if err := s.backend.SaveWebAuthnChallenge(ctx, rec); err != nil {
		return "", time.Time{}, err
	}
	return challengeID, expiresAt, nil
}

func (s *Service) decryptAndVerifyChallenge(rec *auth.WebAuthnChallengeRecord) (gowebauthn.SessionData, error) {
	if rec.RPID != s.cfg.RPID {
		return gowebauthn.SessionData{}, ErrRelyingPartyMismatch
	}
	aad := crypto.AADContext{
		RecordType:    aadRecordTypeChallenge,
		RecordID:      rec.ID,
		RecordVersion: 1,
	}
	env := &crypto.EncryptedEnvelope{
		SchemaVersion: crypto.AESGCMEnvelopeVersionV1,
		KeyID:         rec.EncryptionKeyID,
		KeyVersion:    rec.EncryptionKeyVersion,
		Nonce:         rec.SessionDataNonce,
		Ciphertext:    rec.EncryptedSessionData,
	}
	plaintext, err := crypto.Decrypt(s.km.DataEncryptionKey, env, aad)
	if err != nil {
		return gowebauthn.SessionData{}, err
	}
	defer func() {
		for i := range plaintext {
			plaintext[i] = 0
		}
	}()

	var sessionData gowebauthn.SessionData
	if err := json.Unmarshal(plaintext, &sessionData); err != nil {
		return gowebauthn.SessionData{}, fmt.Errorf("decode webauthn session data: %w", err)
	}
	if sessionData.GetRelyingPartyID(s.cfg.RPID) != s.cfg.RPID {
		return gowebauthn.SessionData{}, ErrRelyingPartyMismatch
	}
	return sessionData, nil
}

// GetEnrollmentStatus returns safe, non-PII enrollment status for onboarding UI.
func (s *Service) GetEnrollmentStatus(ctx context.Context) (EnrollmentStatus, error) {
	count, err := s.backend.CountWebAuthnCredentials(ctx)
	if err != nil {
		return EnrollmentStatus{}, err
	}
	return EnrollmentStatus{
		Initialized:      count > 0,
		RegistrationOpen: count == 0,
		RPID:             s.cfg.RPID,
	}, nil
}

func (s *Service) startRegistrationForUser(ctx context.Context, user *auth.UserRecord, now time.Time) (*BeginResult, error) {
	if user.Status != "ACTIVE" {
		return nil, auth.ErrForbidden
	}

	activeCreds, err := s.backend.ListActiveWebAuthnCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	waUser := toWebAuthnUser(*user, activeCreds)

	var opts []gowebauthn.RegistrationOption
	if len(waUser.creds) > 0 {
		exclusions := make([]protocol.CredentialDescriptor, 0, len(waUser.creds))
		for _, c := range waUser.creds {
			exclusions = append(exclusions, c.Descriptor())
		}
		opts = append(opts, gowebauthn.WithExclusions(exclusions))
	}

	creation, sessionData, err := s.wa.BeginRegistration(waUser, opts...)
	if err != nil {
		return nil, err
	}
	challengeID, expiresAt, err := s.saveEncryptedChallenge(ctx, user.ID, "REGISTRATION", sessionData, now)
	if err != nil {
		return nil, err
	}
	return &BeginResult{
		ChallengeID: challengeID,
		ExpiresAt:   expiresAt,
		Options:     creation,
	}, nil
}

// BeginRegistration starts the initial unauthenticated first-user passkey registration ceremony.
// Once any passkey credential exists in the backend, public registration fails closed with ErrRegistrationClosed.
func (s *Service) BeginRegistration(ctx context.Context, username, displayName string) (*BeginResult, error) {
	username = strings.TrimSpace(username)
	displayName = strings.TrimSpace(displayName)
	if !validUsernameRe.MatchString(username) {
		return nil, ErrInvalidUsername
	}
	if displayName == "" || len(displayName) > 128 {
		return nil, ErrInvalidDisplayName
	}

	count, err := s.backend.CountWebAuthnCredentials(ctx)
	if err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, auth.ErrRegistrationClosed
	}

	now := s.nowFn().UTC()
	user, err := s.backend.CreateOrGetUserForRegistration(ctx, username, displayName, now)
	if err != nil {
		return nil, err
	}
	return s.startRegistrationForUser(ctx, user, now)
}

// BeginAuthenticatedRegistration starts registration of an additional passkey strictly for the signed-in user.
func (s *Service) BeginAuthenticatedRegistration(ctx context.Context, userID string) (*BeginResult, error) {
	now := s.nowFn().UTC()
	user, err := s.backend.GetUserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return nil, err
	}
	return s.startRegistrationForUser(ctx, user, now)
}

func (s *Service) verifyRegistrationCredential(ctx context.Context, user *auth.UserRecord, sessionData gowebauthn.SessionData, rawCredentialJSON []byte, now time.Time) (auth.WebAuthnCredentialRecord, error) {
	activeCreds, err := s.backend.ListActiveWebAuthnCredentials(ctx, user.ID)
	if err != nil {
		return auth.WebAuthnCredentialRecord{}, err
	}
	waUser := toWebAuthnUser(*user, activeCreds)

	parsedResp, err := protocol.ParseCredentialCreationResponseBytes(rawCredentialJSON)
	if err != nil {
		return auth.WebAuthnCredentialRecord{}, err
	}
	cred, err := s.wa.CreateCredential(waUser, sessionData, parsedResp)
	if err != nil {
		return auth.WebAuthnCredentialRecord{}, err
	}

	credUUID, err := newUUIDv4()
	if err != nil {
		return auth.WebAuthnCredentialRecord{}, err
	}
	attType := strings.TrimSpace(cred.AttestationType)
	if attType == "" {
		attType = "none"
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	var aaguid []byte
	if len(cred.Authenticator.AAGUID) > 0 {
		aaguid = append([]byte(nil), cred.Authenticator.AAGUID...)
	}

	return auth.WebAuthnCredentialRecord{
		ID:              credUUID,
		UserID:          user.ID,
		CredentialID:    append([]byte(nil), cred.ID...),
		PublicKeyCOSE:   append([]byte(nil), cred.PublicKey...),
		AttestationType: attType,
		AAGUID:          aaguid,
		SignCount:       cred.Authenticator.SignCount,
		Transports:      transports,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		UserVerified:    cred.Flags.UserVerified,
		Status:          "ACTIVE",
		CreatedAt:       now,
	}, nil
}

// FinishRegistration atomically consumes the single-use challenge, verifies attestation,
// enforces first-user bootstrap exclusivity, persists the public credential, and issues a
// short-lived opaque bearer session (hash stored only).
func (s *Service) FinishRegistration(ctx context.Context, challengeID string, rawCredentialJSON []byte) (*FinishResult, error) {
	challengeID = strings.TrimSpace(challengeID)
	if challengeID == "" {
		return nil, ErrInvalidChallengeID
	}
	now := s.nowFn().UTC()

	// Consume challenge FIRST so replays are rejected even if registration is closed or verification fails.
	chal, err := s.backend.ConsumeWebAuthnChallenge(ctx, challengeID, "REGISTRATION", now)
	if err != nil {
		return nil, err
	}
	count, err := s.backend.CountWebAuthnCredentials(ctx)
	if err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, auth.ErrRegistrationClosed
	}
	sessionData, err := s.decryptAndVerifyChallenge(chal)
	if err != nil {
		return nil, err
	}
	user, err := s.backend.GetUserByID(ctx, chal.UserID)
	if err != nil {
		return nil, err
	}
	if user.Status != "ACTIVE" {
		return nil, auth.ErrForbidden
	}
	credRec, err := s.verifyRegistrationCredential(ctx, user, sessionData, rawCredentialJSON, now)
	if err != nil {
		return nil, err
	}

	s.bootstrapMu.Lock()
	err = s.backend.CreateBootstrapWebAuthnCredential(ctx, credRec)
	s.bootstrapMu.Unlock()
	if err != nil {
		return nil, err
	}

	credUUID := credRec.ID
	sessionID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}
	rawToken, tokenHash, err := auth.GenerateSessionToken()
	if err != nil {
		return nil, err
	}
	sessView, err := s.backend.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:            sessionID,
		UserID:               user.ID,
		TokenHash:            tokenHash,
		AuthMethod:           "WEBAUTHN_PASSKEY",
		WebAuthnCredentialID: &credUUID,
		CreatedAt:            now,
		ExpiresAt:            now.Add(s.cfg.SessionTTL),
	})
	if err != nil {
		return nil, err
	}

	return &FinishResult{
		User:         *user,
		CredentialID: credUUID,
		Session:      *sessView,
		SessionToken: rawToken,
	}, nil
}

// FinishAuthenticatedRegistration registers an additional passkey bound strictly to the authenticated user.
func (s *Service) FinishAuthenticatedRegistration(ctx context.Context, userID, challengeID string, rawCredentialJSON []byte) (*FinishResult, error) {
	challengeID = strings.TrimSpace(challengeID)
	if challengeID == "" {
		return nil, ErrInvalidChallengeID
	}
	now := s.nowFn().UTC()

	// Consume challenge FIRST so replays are rejected even if ownership or verification fails.
	chal, err := s.backend.ConsumeWebAuthnChallenge(ctx, challengeID, "REGISTRATION", now)
	if err != nil {
		return nil, err
	}
	if chal.UserID != strings.TrimSpace(userID) {
		return nil, auth.ErrForbidden
	}
	sessionData, err := s.decryptAndVerifyChallenge(chal)
	if err != nil {
		return nil, err
	}
	user, err := s.backend.GetUserByID(ctx, chal.UserID)
	if err != nil {
		return nil, err
	}
	if user.Status != "ACTIVE" {
		return nil, auth.ErrForbidden
	}
	credRec, err := s.verifyRegistrationCredential(ctx, user, sessionData, rawCredentialJSON, now)
	if err != nil {
		return nil, err
	}
	if err := s.backend.CreateWebAuthnCredential(ctx, credRec); err != nil {
		return nil, err
	}

	return &FinishResult{
		User:         *user,
		CredentialID: credRec.ID,
	}, nil
}

// BeginAuthentication starts a passkey authentication ceremony for a registered user.
func (s *Service) BeginAuthentication(ctx context.Context, username string) (*BeginResult, error) {
	username = strings.TrimSpace(username)
	if !validUsernameRe.MatchString(username) {
		return nil, ErrInvalidUsername
	}
	user, err := s.backend.GetUserByUsername(ctx, username)
	if err != nil {
		return nil, err
	}
	if user.Status != "ACTIVE" {
		return nil, auth.ErrForbidden
	}
	activeCreds, err := s.backend.ListActiveWebAuthnCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if len(activeCreds) == 0 {
		return nil, auth.ErrCredentialNotFound
	}
	waUser := toWebAuthnUser(*user, activeCreds)
	assertion, sessionData, err := s.wa.BeginLogin(waUser, gowebauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	now := s.nowFn().UTC()
	challengeID, expiresAt, err := s.saveEncryptedChallenge(ctx, user.ID, "AUTHENTICATION", sessionData, now)
	if err != nil {
		return nil, err
	}
	return &BeginResult{
		ChallengeID: challengeID,
		ExpiresAt:   expiresAt,
		Options:     assertion,
	}, nil
}

// FinishAuthentication atomically consumes the single-use challenge, verifies the assertion,
// updates sign count/flags, rejects clone warnings, and issues a short-lived opaque bearer session.
func (s *Service) FinishAuthentication(ctx context.Context, challengeID string, rawAssertionJSON []byte) (*FinishResult, error) {
	challengeID = strings.TrimSpace(challengeID)
	if challengeID == "" {
		return nil, ErrInvalidChallengeID
	}
	now := s.nowFn().UTC()

	// Consume challenge FIRST so replays are rejected even if verification fails.
	chal, err := s.backend.ConsumeWebAuthnChallenge(ctx, challengeID, "AUTHENTICATION", now)
	if err != nil {
		return nil, err
	}
	sessionData, err := s.decryptAndVerifyChallenge(chal)
	if err != nil {
		return nil, err
	}
	user, err := s.backend.GetUserByID(ctx, chal.UserID)
	if err != nil {
		return nil, err
	}
	if user.Status != "ACTIVE" {
		return nil, auth.ErrForbidden
	}
	activeCreds, err := s.backend.ListActiveWebAuthnCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if len(activeCreds) == 0 {
		return nil, auth.ErrCredentialRevoked
	}
	waUser := toWebAuthnUser(*user, activeCreds)

	parsedResp, err := protocol.ParseCredentialRequestResponseBytes(rawAssertionJSON)
	if err != nil {
		return nil, err
	}
	cred, err := s.wa.ValidateLogin(waUser, sessionData, parsedResp)
	if err != nil {
		return nil, err
	}
	if cred.Authenticator.CloneWarning {
		return nil, ErrAuthenticatorCloneDetected
	}

	var matchedID string
	for _, r := range activeCreds {
		if bytes.Equal(r.CredentialID, cred.ID) {
			matchedID = r.ID
			break
		}
	}
	if matchedID == "" {
		return nil, auth.ErrCredentialNotFound
	}
	if err := s.backend.UpdateWebAuthnCredentialAfterLogin(
		ctx,
		matchedID,
		cred.Authenticator.SignCount,
		cred.Flags.BackupEligible,
		cred.Flags.BackupState,
		cred.Flags.UserVerified,
		now,
	); err != nil {
		return nil, err
	}

	sessionID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}
	rawToken, tokenHash, err := auth.GenerateSessionToken()
	if err != nil {
		return nil, err
	}
	sessView, err := s.backend.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:            sessionID,
		UserID:               user.ID,
		TokenHash:            tokenHash,
		AuthMethod:           "WEBAUTHN_PASSKEY",
		WebAuthnCredentialID: &matchedID,
		CreatedAt:            now,
		ExpiresAt:            now.Add(s.cfg.SessionTTL),
	})
	if err != nil {
		return nil, err
	}

	return &FinishResult{
		User:         *user,
		CredentialID: matchedID,
		Session:      *sessView,
		SessionToken: rawToken,
	}, nil
}

// AuthenticateSession validates an opaque bearer session token using hash-only lookup.
func (s *Service) AuthenticateSession(ctx context.Context, rawBearerToken string) (*auth.AuthenticatedSession, error) {
	if strings.TrimSpace(rawBearerToken) == "" {
		return nil, ErrEmptySessionToken
	}
	tokenHash := auth.HashToken(rawBearerToken)
	return s.backend.AuthenticateUserSession(ctx, tokenHash, s.nowFn().UTC())
}

// RotateSession atomically revokes the current session and issues a new opaque bearer token.
func (s *Service) RotateSession(ctx context.Context, current *auth.SessionView) (*auth.SessionView, string, error) {
	if current == nil {
		return nil, "", auth.ErrSessionNotFound
	}
	now := s.nowFn().UTC()
	newSessionID, err := newUUIDv4()
	if err != nil {
		return nil, "", err
	}
	rawToken, tokenHash, err := auth.GenerateSessionToken()
	if err != nil {
		return nil, "", err
	}
	view, err := s.backend.RotateUserSession(ctx, current.SessionID, newSessionID, tokenHash, now, now.Add(s.cfg.SessionTTL))
	if err != nil {
		return nil, "", err
	}
	return view, rawToken, nil
}

// RevokeSession revokes a user session (logout).
func (s *Service) RevokeSession(ctx context.Context, sessionID, userID, reason string) error {
	return s.backend.RevokeUserSession(ctx, sessionID, userID, reason, s.nowFn().UTC())
}

// ListCredentials returns active WebAuthn credentials owned by userID.
func (s *Service) ListCredentials(ctx context.Context, userID string) ([]auth.WebAuthnCredentialRecord, error) {
	return s.backend.ListActiveWebAuthnCredentials(ctx, userID)
}

// RevokeCredential revokes a WebAuthn credential owned by userID.
func (s *Service) RevokeCredential(ctx context.Context, userID, credID, reason string) (*auth.WebAuthnCredentialRecord, error) {
	return s.backend.RevokeWebAuthnCredential(ctx, userID, credID, reason, s.nowFn().UTC())
}
