package db

import (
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
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/auth"
)

var validIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{3,64}$`)

const maxGrantTTLSecs = 30 * 24 * 60 * 60

// PostgresRepository implements auth.Backend and full Batch 2 durable enforcement.
// No security-critical payment state is held in memory.
type PostgresRepository struct {
	pool           *pgxpool.Pool
	adminTokenHash [32]byte
}

var _ auth.Backend = (*PostgresRepository)(nil)

// NewPostgresRepository connects a pooled payguard_app connection and validates connectivity.
func NewPostgresRepository(ctx context.Context, dsn, adminToken string) (*PostgresRepository, error) {
	if strings.TrimSpace(adminToken) == "" {
		return nil, auth.ErrEmptyAdminToken
	}
	if strings.TrimSpace(dsn) == "" {
		return nil, ErrMissingDatabaseURL
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database URL (%s): %w", RedactDSN(dsn), err)
	}
	poolCfg.MaxConns = 40
	poolCfg.MinConns = 2
	poolCfg.MaxConnLifetime = 30 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect database pool (%s): %w", RedactDSN(dsn), err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database (%s): %w", RedactDSN(dsn), err)
	}
	return &PostgresRepository{
		pool:           pool,
		adminTokenHash: auth.HashToken(adminToken),
	}, nil
}

// Pool exposes the underlying pool for integration checks and graceful shutdown.
func (r *PostgresRepository) Pool() *pgxpool.Pool { return r.pool }

// Close gracefully drains and closes the PostgreSQL connection pool.
func (r *PostgresRepository) Close() {
	if r.pool != nil {
		r.pool.Close()
	}
}

func (r *PostgresRepository) HealthCheck(ctx context.Context) (string, error) {
	if r.pool == nil {
		return "unavailable", errors.New("database pool closed")
	}
	if err := r.pool.Ping(ctx); err != nil {
		return "unavailable", err
	}
	return "ok", nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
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

func newGrantID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "GRT_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (r *PostgresRepository) VerifyAdmin(rawToken string) (isAdmin bool, isNonAdminPrincipal bool) {
	if rawToken == "" {
		return false, false
	}
	presented := auth.HashToken(rawToken)
	if subtle.ConstantTimeCompare(presented[:], r.adminTokenHash[:]) == 1 {
		return true, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var exists int
	if err := r.pool.QueryRow(ctx, "SELECT 1 FROM agents WHERE token_hash = $1", presented[:]).Scan(&exists); err == nil {
		return false, true
	}
	if err := r.pool.QueryRow(ctx, "SELECT 1 FROM sessions WHERE token_hash = $1 AND revoked_at IS NULL", presented[:]).Scan(&exists); err == nil {
		return false, true
	}
	return false, false
}

func (r *PostgresRepository) AuthenticateAgentBearer(ctx context.Context, rawToken string) (*auth.AgentIdentity, bool, string, bool) {
	if rawToken == "" {
		return nil, false, "MISSING_OR_INVALID_AUTH", false
	}
	presented := auth.HashToken(rawToken)
	if subtle.ConstantTimeCompare(presented[:], r.adminTokenHash[:]) == 1 {
		return nil, true, "AGENT_CREDENTIAL_REQUIRED", false
	}
	if strings.HasPrefix(rawToken, "pg_sess_") {
		return nil, true, "AGENT_CREDENTIAL_REQUIRED", false
	}
	var sessExists int
	if err := r.pool.QueryRow(ctx, "SELECT 1 FROM sessions WHERE token_hash = $1", presented[:]).Scan(&sessExists); err == nil {
		return nil, true, "AGENT_CREDENTIAL_REQUIRED", false
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, "DATABASE_UNAVAILABLE", false
	}

	var ident auth.AgentIdentity
	var jwkBytes []byte
	err := r.pool.QueryRow(ctx, `
		SELECT agent_id, owner_user_id::text, display_name, require_ed25519, ap2_public_jwk, status
		FROM agents
		WHERE token_hash = $1
	`, presented[:]).Scan(&ident.AgentID, &ident.OwnerUserID, &ident.DisplayName, &ident.RequireEd25519, &jwkBytes, &ident.Status)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, false, "DATABASE_UNAVAILABLE", false
		}
		return nil, false, "AGENT_AUTHENTICATION_FAILED", false
	}
	if ident.Status != "ACTIVE" {
		return nil, false, "AGENT_REVOKED", false
	}
	if len(jwkBytes) > 0 {
		ident.AP2PublicJWK = json.RawMessage(jwkBytes)
	}
	return &ident, false, "", true
}

func (r *PostgresRepository) ValidateNewAgent(ctx context.Context, agentID, displayName string, requestedCaps []string) error {
	if !validIDRe.MatchString(agentID) {
		return auth.ErrInvalidAgentID
	}
	trimmed := strings.TrimSpace(displayName)
	if trimmed == "" || len(trimmed) > 128 {
		return auth.ErrInvalidDisplayName
	}
	if len(requestedCaps) == 0 {
		return auth.ErrInvalidCapability
	}
	for _, c := range requestedCaps {
		if c != auth.CapabilityPaymentsCreate {
			return auth.ErrInvalidCapability
		}
	}
	var exists int
	err := r.pool.QueryRow(ctx, "SELECT 1 FROM agents WHERE agent_id = $1", agentID).Scan(&exists)
	if err == nil {
		return auth.ErrAgentAlreadyExists
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return nil
}

func (r *PostgresRepository) RegisterAgent(ctx context.Context, params auth.RegisterAgentParams) (*auth.AgentRecord, *auth.AgentKeyRecord, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)

	var tokHash []byte
	if params.TokenHash != nil {
		tokHash = params.TokenHash[:]
	}
	var jwkVal any
	if len(params.AP2PublicJWK) > 0 {
		jwkVal = []byte(params.AP2PublicJWK)
	}
	ts := params.RegisteredAt.UTC()
	_, err = tx.Exec(ctx, `
		INSERT INTO agents (
			agent_id, owner_user_id, display_name, requested_capabilities,
			token_hash, require_ed25519, ap2_public_jwk, status, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'ACTIVE', $8)
	`, params.AgentID, params.OwnerUserID, strings.TrimSpace(params.DisplayName), params.RequestedCapabilities, tokHash, params.RequireEd25519, jwkVal, ts)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, nil, auth.ErrAgentAlreadyExists
		}
		return nil, nil, err
	}

	var keyRec *auth.AgentKeyRecord
	if len(params.InitialPublicKey) == ed25519.PublicKeySize {
		keyID := params.InitialKeyID
		if keyID == "" {
			keyID = params.AgentID + "-ed25519-v1"
		}
		pubCopy := append([]byte(nil), params.InitialPublicKey...)
		fp := sha256.Sum256(pubCopy)
		_, err = tx.Exec(ctx, `
			INSERT INTO agent_keys (
				key_id, agent_id, key_version, algorithm, public_key_bytes,
				public_key_fingerprint, status, created_at
			) VALUES ($1, $2, 1, 'ED25519', $3, $4, 'ACTIVE', $5)
		`, keyID, params.AgentID, pubCopy, fp[:], ts)
		if err != nil {
			if isUniqueViolation(err) {
				return nil, nil, auth.ErrAgentKeyAlreadyExists
			}
			return nil, nil, err
		}
		keyRec = &auth.AgentKeyRecord{
			KeyID:                keyID,
			AgentID:              params.AgentID,
			KeyVersion:           1,
			Algorithm:            "ED25519",
			PublicKeyBytes:       pubCopy,
			PublicKeyFingerprint: fp,
			Status:               "ACTIVE",
			CreatedAt:            ts,
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}

	rec := &auth.AgentRecord{
		AgentID:               params.AgentID,
		OwnerUserID:           params.OwnerUserID,
		DisplayName:           strings.TrimSpace(params.DisplayName),
		RequestedCapabilities: append([]string(nil), params.RequestedCapabilities...),
		RequireEd25519:        params.RequireEd25519,
		AP2PublicJWK:          params.AP2PublicJWK,
		Status:                "ACTIVE",
		RegisteredAt:          ts,
	}
	if params.TokenHash != nil {
		rec.TokenHash = *params.TokenHash
		rec.HasTokenHash = true
	}
	return rec, keyRec, nil
}

func (r *PostgresRepository) GetAgentAndKey(ctx context.Context, agentID, keyID string) (*auth.AgentIdentity, *auth.AgentKeyRecord, error) {
	var ident auth.AgentIdentity
	var jwkBytes []byte
	err := r.pool.QueryRow(ctx, `
		SELECT agent_id, owner_user_id::text, display_name, require_ed25519, ap2_public_jwk, status
		FROM agents WHERE agent_id = $1
	`, agentID).Scan(&ident.AgentID, &ident.OwnerUserID, &ident.DisplayName, &ident.RequireEd25519, &jwkBytes, &ident.Status)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, auth.ErrAgentNotFound
		}
		return nil, nil, err
	}
	if len(jwkBytes) > 0 {
		ident.AP2PublicJWK = json.RawMessage(jwkBytes)
	}
	if keyID == "" {
		return &ident, nil, nil
	}
	var key auth.AgentKeyRecord
	var fp []byte
	err = r.pool.QueryRow(ctx, `
		SELECT key_id, agent_id, key_version, algorithm, public_key_bytes,
			public_key_fingerprint, status, created_at, expires_at, rotated_at, revoked_at, COALESCE(revoke_reason, '')
		FROM agent_keys WHERE key_id = $1 AND agent_id = $2
	`, keyID, agentID).Scan(
		&key.KeyID, &key.AgentID, &key.KeyVersion, &key.Algorithm, &key.PublicKeyBytes,
		&fp, &key.Status, &key.CreatedAt, &key.ExpiresAt, &key.RotatedAt, &key.RevokedAt, &key.RevokeReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &ident, nil, auth.ErrAgentKeyNotFound
		}
		return &ident, nil, err
	}
	copy(key.PublicKeyFingerprint[:], fp)
	return &ident, &key, nil
}

func (r *PostgresRepository) AddAgentKey(ctx context.Context, agentID, keyID string, pub ed25519.PublicKey, now time.Time) (*auth.AgentKeyRecord, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var exists int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM agents WHERE agent_id = $1 FOR UPDATE", agentID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrAgentNotFound
		}
		return nil, err
	}
	var nextVer uint32
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(key_version), 0) + 1 FROM agent_keys WHERE agent_id = $1", agentID).Scan(&nextVer); err != nil {
		return nil, err
	}
	pubCopy := append([]byte(nil), pub...)
	fp := sha256.Sum256(pubCopy)
	ts := now.UTC()
	_, err = tx.Exec(ctx, `
		INSERT INTO agent_keys (
			key_id, agent_id, key_version, algorithm, public_key_bytes,
			public_key_fingerprint, status, created_at
		) VALUES ($1, $2, $3, 'ED25519', $4, $5, 'ACTIVE', $6)
	`, keyID, agentID, nextVer, pubCopy, fp[:], ts)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, auth.ErrAgentKeyAlreadyExists
		}
		return nil, err
	}
	if _, err := tx.Exec(ctx, "UPDATE agents SET require_ed25519 = TRUE WHERE agent_id = $1", agentID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &auth.AgentKeyRecord{
		KeyID:                keyID,
		AgentID:              agentID,
		KeyVersion:           nextVer,
		Algorithm:            "ED25519",
		PublicKeyBytes:       pubCopy,
		PublicKeyFingerprint: fp,
		Status:               "ACTIVE",
		CreatedAt:            ts,
	}, nil
}

func (r *PostgresRepository) RotateAgentKey(ctx context.Context, agentID, oldKeyID, newKeyID string, newPub ed25519.PublicKey, now time.Time) (*auth.AgentKeyRecord, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var oldStatus string
	err = tx.QueryRow(ctx, `
		SELECT status FROM agent_keys WHERE agent_id = $1 AND key_id = $2 FOR UPDATE
	`, agentID, oldKeyID).Scan(&oldStatus)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrAgentKeyNotFound
		}
		return nil, err
	}
	if oldStatus != "ACTIVE" {
		return nil, auth.ErrAgentKeyRevoked
	}
	ts := now.UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE agent_keys SET status = 'REVOKED', rotated_at = $3, revoked_at = $3, revoke_reason = 'rotated'
		WHERE agent_id = $1 AND key_id = $2
	`, agentID, oldKeyID, ts); err != nil {
		return nil, err
	}
	var nextVer uint32
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(key_version), 0) + 1 FROM agent_keys WHERE agent_id = $1", agentID).Scan(&nextVer); err != nil {
		return nil, err
	}
	pubCopy := append([]byte(nil), newPub...)
	fp := sha256.Sum256(pubCopy)
	_, err = tx.Exec(ctx, `
		INSERT INTO agent_keys (
			key_id, agent_id, key_version, algorithm, public_key_bytes,
			public_key_fingerprint, status, created_at
		) VALUES ($1, $2, $3, 'ED25519', $4, $5, 'ACTIVE', $6)
	`, newKeyID, agentID, nextVer, pubCopy, fp[:], ts)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, auth.ErrAgentKeyAlreadyExists
		}
		return nil, err
	}
	if _, err := tx.Exec(ctx, "UPDATE agents SET require_ed25519 = TRUE WHERE agent_id = $1", agentID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &auth.AgentKeyRecord{
		KeyID:                newKeyID,
		AgentID:              agentID,
		KeyVersion:           nextVer,
		Algorithm:            "ED25519",
		PublicKeyBytes:       pubCopy,
		PublicKeyFingerprint: fp,
		Status:               "ACTIVE",
		CreatedAt:            ts,
	}, nil
}

func (r *PostgresRepository) RevokeAgentKey(ctx context.Context, agentID, keyID, reason string, now time.Time) (*auth.AgentKeyRecord, error) {
	ts := now.UTC()
	var rec auth.AgentKeyRecord
	var fp []byte
	err := r.pool.QueryRow(ctx, `
		UPDATE agent_keys
		SET status = 'REVOKED', revoked_at = $3, revoke_reason = $4
		WHERE agent_id = $1 AND key_id = $2
		RETURNING key_id, agent_id, key_version, algorithm, public_key_bytes,
			public_key_fingerprint, status, created_at, expires_at, rotated_at, revoked_at, COALESCE(revoke_reason, '')
	`, agentID, keyID, ts, strings.TrimSpace(reason)).Scan(
		&rec.KeyID, &rec.AgentID, &rec.KeyVersion, &rec.Algorithm, &rec.PublicKeyBytes,
		&fp, &rec.Status, &rec.CreatedAt, &rec.ExpiresAt, &rec.RotatedAt, &rec.RevokedAt, &rec.RevokeReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrAgentKeyNotFound
		}
		return nil, err
	}
	copy(rec.PublicKeyFingerprint[:], fp)
	return &rec, nil
}

func (r *PostgresRepository) ConsumeAgentNonce(ctx context.Context, rec auth.NonceRecord) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		INSERT INTO agent_request_nonces (
			agent_id, key_id, nonce, http_method, request_path, body_sha256, request_timestamp, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (agent_id, nonce) DO NOTHING
	`, rec.AgentID, rec.KeyID, rec.Nonce, rec.HTTPMethod, rec.RequestPath, rec.BodySHA256[:], rec.RequestTimestamp.UTC(), rec.ExpiresAt.UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *PostgresRepository) GrantCapability(agentID, missionID, scope string, expiresInSecs *int64, now time.Time) (*auth.CapabilityGrant, error) {
	if !validIDRe.MatchString(agentID) {
		return nil, auth.ErrInvalidAgentID
	}
	if !validIDRe.MatchString(missionID) {
		return nil, auth.ErrInvalidMissionID
	}
	if scope != auth.CapabilityPaymentsCreate {
		return nil, auth.ErrInvalidCapability
	}
	var expiresAt *time.Time
	if expiresInSecs != nil {
		if *expiresInSecs <= 0 || *expiresInSecs > maxGrantTTLSecs {
			return nil, auth.ErrInvalidExpiry
		}
		t := now.UTC().Add(time.Duration(*expiresInSecs) * time.Second)
		expiresAt = &t
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var exists int
	if err := r.pool.QueryRow(ctx, "SELECT 1 FROM agents WHERE agent_id = $1", agentID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrAgentNotFound
		}
		return nil, err
	}
	grantID, err := newGrantID()
	if err != nil {
		return nil, err
	}
	ts := now.UTC()
	_, err = r.pool.Exec(ctx, `
		INSERT INTO capability_grants (grant_id, agent_id, mission_id, scope, issued_at, expires_at, revoked)
		VALUES ($1, $2, $3, $4, $5, $6, FALSE)
	`, grantID, agentID, missionID, scope, ts, expiresAt)
	if err != nil {
		return nil, err
	}
	return &auth.CapabilityGrant{
		GrantID:   grantID,
		AgentID:   agentID,
		MissionID: missionID,
		Scope:     scope,
		IssuedAt:  ts,
		ExpiresAt: expiresAt,
		Revoked:   false,
	}, nil
}

func (r *PostgresRepository) RevokeCapability(agentID, missionID, scope, reason string, now time.Time) (*auth.CapabilityGrant, error) {
	if !validIDRe.MatchString(agentID) {
		return nil, auth.ErrInvalidAgentID
	}
	if !validIDRe.MatchString(missionID) {
		return nil, auth.ErrInvalidMissionID
	}
	if scope != auth.CapabilityPaymentsCreate {
		return nil, auth.ErrInvalidCapability
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var exists int
	if err := r.pool.QueryRow(ctx, "SELECT 1 FROM agents WHERE agent_id = $1", agentID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrAgentNotFound
		}
		return nil, err
	}
	ts := now.UTC()
	var g auth.CapabilityGrant
	err := r.pool.QueryRow(ctx, `
		UPDATE capability_grants
		SET revoked = TRUE, revoked_at = $4, revoke_reason = $5
		WHERE grant_id = (
			SELECT grant_id FROM capability_grants
			WHERE agent_id = $1 AND mission_id = $2 AND scope = $3
			ORDER BY issued_at DESC LIMIT 1
		)
		RETURNING grant_id, agent_id, mission_id, scope, issued_at, expires_at, revoked, revoked_at, COALESCE(revoke_reason, '')
	`, agentID, missionID, scope, ts, strings.TrimSpace(reason)).Scan(
		&g.GrantID, &g.AgentID, &g.MissionID, &g.Scope, &g.IssuedAt, &g.ExpiresAt, &g.Revoked, &g.RevokedAt, &g.RevokeReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrGrantNotFound
		}
		return nil, err
	}
	return &g, nil
}

func (r *PostgresRepository) CheckCapability(agentID, missionID, scope string, now time.Time) *auth.CapabilityError {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var exists int
	if err := r.pool.QueryRow(ctx, "SELECT 1 FROM agents WHERE agent_id = $1 AND status = 'ACTIVE'", agentID).Scan(&exists); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return &auth.CapabilityError{Code: "DATABASE_UNAVAILABLE", Message: "database unavailable; failing closed"}
		}
		return &auth.CapabilityError{Code: "AGENT_NOT_REGISTERED", Message: "agent is not registered or inactive"}
	}
	var revoked bool
	var expiresAt *time.Time
	err := r.pool.QueryRow(ctx, `
		SELECT revoked, expires_at
		FROM capability_grants
		WHERE agent_id = $1 AND mission_id = $2 AND scope = $3
		ORDER BY issued_at DESC LIMIT 1
	`, agentID, missionID, scope).Scan(&revoked, &expiresAt)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return &auth.CapabilityError{Code: "DATABASE_UNAVAILABLE", Message: "database unavailable; failing closed"}
		}
		var other int
		if oErr := r.pool.QueryRow(ctx, `
			SELECT 1 FROM capability_grants WHERE agent_id = $1 AND scope = $2 AND revoked = FALSE LIMIT 1
		`, agentID, scope).Scan(&other); oErr == nil {
			return &auth.CapabilityError{
				Code:    "CAPABILITY_MISSION_MISMATCH",
				Message: fmt.Sprintf("agent '%s' has no '%s' grant bound to mission '%s'", agentID, scope, missionID),
			}
		} else if !errors.Is(oErr, pgx.ErrNoRows) {
			return &auth.CapabilityError{Code: "DATABASE_UNAVAILABLE", Message: "database unavailable; failing closed"}
		}
		return &auth.CapabilityError{
			Code:    "CAPABILITY_NOT_GRANTED",
			Message: fmt.Sprintf("agent '%s' lacks required capability '%s' for mission '%s'", agentID, scope, missionID),
		}
	}
	if revoked {
		return &auth.CapabilityError{
			Code:    "CAPABILITY_REVOKED",
			Message: fmt.Sprintf("capability '%s' for mission '%s' has been revoked", scope, missionID),
		}
	}
	if expiresAt != nil && !now.UTC().Before(*expiresAt) {
		return &auth.CapabilityError{
			Code:    "CAPABILITY_EXPIRED",
			Message: fmt.Sprintf("capability '%s' for mission '%s' has expired", scope, missionID),
		}
	}
	return nil
}

func (r *PostgresRepository) RecordAuthorizedTx(_, _, _ string) {
	// No-op for PostgreSQL: authoritative tx ownership is persisted in payment_attempts.
}

func (r *PostgresRepository) LookupAuthorizedTx(txID string) (auth.TxOwnership, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var o auth.TxOwnership
	err := r.pool.QueryRow(ctx, `
		SELECT agent_id, mission_id FROM payment_attempts WHERE tx_id = $1
	`, txID).Scan(&o.AgentID, &o.MissionID)
	if err != nil {
		return auth.TxOwnership{}, false
	}
	return o, true
}

func (r *PostgresRepository) CreateOrGetUserForRegistration(ctx context.Context, username, displayName string, now time.Time) (*auth.UserRecord, error) {
	existing, err := r.GetUserByUsername(ctx, username)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, auth.ErrUserNotFound) {
		return nil, err
	}
	uid, err := newUUIDv4()
	if err != nil {
		return nil, err
	}
	handle := make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return nil, err
	}
	ts := now.UTC()
	var u auth.UserRecord
	err = r.pool.QueryRow(ctx, `
		INSERT INTO users (id, username, display_name, webauthn_user_handle, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'ACTIVE', $5, $5)
		ON CONFLICT (username) DO UPDATE SET updated_at = users.updated_at
		RETURNING id::text, username, display_name, webauthn_user_handle, status, created_at, updated_at
	`, uid, username, displayName, handle, ts).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.WebAuthnUserHandle, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *PostgresRepository) GetUserByUsername(ctx context.Context, username string) (*auth.UserRecord, error) {
	var u auth.UserRecord
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, username, display_name, webauthn_user_handle, status, created_at, updated_at
		FROM users WHERE username = $1
	`, username).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.WebAuthnUserHandle, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrUserNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (r *PostgresRepository) GetUserByID(ctx context.Context, userID string) (*auth.UserRecord, error) {
	var u auth.UserRecord
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, username, display_name, webauthn_user_handle, status, created_at, updated_at
		FROM users WHERE id = $1
	`, userID).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.WebAuthnUserHandle, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrUserNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (r *PostgresRepository) SaveWebAuthnChallenge(ctx context.Context, rec auth.WebAuthnChallengeRecord) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO webauthn_challenges (
			id, user_id, ceremony_type, challenge_hash, encrypted_session_data,
			session_data_nonce, encryption_key_id, encryption_key_version, rp_id, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, rec.ID, rec.UserID, rec.CeremonyType, rec.ChallengeHash[:], rec.EncryptedSessionData,
		rec.SessionDataNonce[:], rec.EncryptionKeyID, rec.EncryptionKeyVersion, rec.RPID, rec.CreatedAt.UTC(), rec.ExpiresAt.UTC())
	return err
}

func (r *PostgresRepository) ConsumeWebAuthnChallenge(ctx context.Context, challengeID, ceremonyType string, now time.Time) (*auth.WebAuthnChallengeRecord, error) {
	ts := now.UTC()
	var rec auth.WebAuthnChallengeRecord
	var chHash, nonce []byte
	err := r.pool.QueryRow(ctx, `
		UPDATE webauthn_challenges
		SET consumed_at = $3
		WHERE id = $1 AND ceremony_type = $2 AND consumed_at IS NULL AND expires_at > $3
		RETURNING id::text, user_id::text, ceremony_type, challenge_hash, encrypted_session_data,
			session_data_nonce, encryption_key_id, encryption_key_version, rp_id, created_at, expires_at, consumed_at
	`, challengeID, ceremonyType, ts).Scan(
		&rec.ID, &rec.UserID, &rec.CeremonyType, &chHash, &rec.EncryptedSessionData,
		&nonce, &rec.EncryptionKeyID, &rec.EncryptionKeyVersion, &rec.RPID, &rec.CreatedAt, &rec.ExpiresAt, &rec.ConsumedAt,
	)
	if err == nil {
		copy(rec.ChallengeHash[:], chHash)
		copy(rec.SessionDataNonce[:], nonce)
		return &rec, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var consumedAt *time.Time
	var expiresAt time.Time
	qErr := r.pool.QueryRow(ctx, `
		SELECT consumed_at, expires_at FROM webauthn_challenges WHERE id = $1 AND ceremony_type = $2
	`, challengeID, ceremonyType).Scan(&consumedAt, &expiresAt)
	if qErr != nil {
		return nil, auth.ErrChallengeNotFound
	}
	if consumedAt != nil {
		return nil, auth.ErrChallengeConsumed
	}
	if !ts.Before(expiresAt) {
		return nil, auth.ErrChallengeExpired
	}
	return nil, auth.ErrChallengeNotFound
}

func (r *PostgresRepository) CountWebAuthnCredentials(ctx context.Context) (int, error) {
	var count int
	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM webauthn_credentials`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (r *PostgresRepository) CreateBootstrapWebAuthnCredential(ctx context.Context, rec auth.WebAuthnCredentialRecord) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize first-user enrollment across gateway instances.
	const bootstrapLockID int64 = 5784694923415736148
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, bootstrapLockID); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM webauthn_credentials`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return auth.ErrRegistrationClosed
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO webauthn_credentials (
			id, user_id, credential_id, public_key_cose, attestation_type, aaguid,
			sign_count, transports, backup_eligible, backup_state, user_verified, status, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'ACTIVE', $12)
	`, rec.ID, rec.UserID, rec.CredentialID, rec.PublicKeyCOSE, rec.AttestationType, rec.AAGUID,
		int64(rec.SignCount), rec.Transports, rec.BackupEligible, rec.BackupState, rec.UserVerified, rec.CreatedAt.UTC())
	if err != nil {
		if isUniqueViolation(err) {
			return auth.ErrConflict
		}
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresRepository) CreateWebAuthnCredential(ctx context.Context, rec auth.WebAuthnCredentialRecord) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO webauthn_credentials (
			id, user_id, credential_id, public_key_cose, attestation_type, aaguid,
			sign_count, transports, backup_eligible, backup_state, user_verified, status, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'ACTIVE', $12)
	`, rec.ID, rec.UserID, rec.CredentialID, rec.PublicKeyCOSE, rec.AttestationType, rec.AAGUID,
		int64(rec.SignCount), rec.Transports, rec.BackupEligible, rec.BackupState, rec.UserVerified, rec.CreatedAt.UTC())
	if isUniqueViolation(err) {
		return auth.ErrConflict
	}
	return err
}

func (r *PostgresRepository) ListActiveWebAuthnCredentials(ctx context.Context, userID string) ([]auth.WebAuthnCredentialRecord, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, user_id::text, credential_id, public_key_cose, attestation_type, aaguid,
			sign_count, transports, backup_eligible, backup_state, user_verified, status, created_at, last_used_at, revoked_at, COALESCE(revoke_reason, '')
		FROM webauthn_credentials
		WHERE user_id = $1 AND status = 'ACTIVE'
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auth.WebAuthnCredentialRecord
	for rows.Next() {
		var c auth.WebAuthnCredentialRecord
		var sc int64
		if err := rows.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKeyCOSE, &c.AttestationType, &c.AAGUID,
			&sc, &c.Transports, &c.BackupEligible, &c.BackupState, &c.UserVerified, &c.Status, &c.CreatedAt, &c.LastUsedAt, &c.RevokedAt, &c.RevokeReason); err != nil {
			return nil, err
		}
		c.SignCount = uint32(sc)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *PostgresRepository) UpdateWebAuthnCredentialAfterLogin(ctx context.Context, credID string, signCount uint32, backupEligible, backupState, userVerified bool, usedAt time.Time) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE webauthn_credentials
		SET sign_count = $2, backup_eligible = $3, backup_state = $4, user_verified = $5, last_used_at = $6
		WHERE id = $1 AND status = 'ACTIVE'
	`, credID, int64(signCount), backupEligible, backupState, userVerified, usedAt.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrCredentialRevoked
	}
	return nil
}

func (r *PostgresRepository) RevokeWebAuthnCredential(ctx context.Context, userID, credID, reason string, now time.Time) (*auth.WebAuthnCredentialRecord, error) {
	ts := now.UTC()
	var c auth.WebAuthnCredentialRecord
	var sc int64
	err := r.pool.QueryRow(ctx, `
		UPDATE webauthn_credentials
		SET status = 'REVOKED', revoked_at = $3, revoke_reason = $4
		WHERE id = $1 AND user_id = $2
		RETURNING id::text, user_id::text, credential_id, public_key_cose, attestation_type, aaguid,
			sign_count, transports, backup_eligible, backup_state, user_verified, status, created_at, last_used_at, revoked_at, COALESCE(revoke_reason, '')
	`, credID, userID, ts, strings.TrimSpace(reason)).Scan(
		&c.ID, &c.UserID, &c.CredentialID, &c.PublicKeyCOSE, &c.AttestationType, &c.AAGUID,
		&sc, &c.Transports, &c.BackupEligible, &c.BackupState, &c.UserVerified, &c.Status, &c.CreatedAt, &c.LastUsedAt, &c.RevokedAt, &c.RevokeReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrCredentialNotFound
		}
		return nil, err
	}
	c.SignCount = uint32(sc)
	return &c, nil
}

func (r *PostgresRepository) CreateUserSession(ctx context.Context, params auth.CreateSessionParams) (*auth.SessionView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if params.RotateOldSessionID != nil {
		if _, err := tx.Exec(ctx, `
			UPDATE sessions SET revoked_at = $3, revoke_reason = 'rotated'
			WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
		`, *params.RotateOldSessionID, params.UserID, params.CreatedAt.UTC()); err != nil {
			return nil, err
		}
	}
	var view auth.SessionView
	err = tx.QueryRow(ctx, `
		INSERT INTO sessions (
			id, user_id, token_hash, auth_method, webauthn_credential_id, rotated_from_session_id, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text, user_id::text, auth_method, webauthn_credential_id::text, created_at, expires_at
	`, params.SessionID, params.UserID, params.TokenHash[:], params.AuthMethod, params.WebAuthnCredentialID, params.RotateOldSessionID, params.CreatedAt.UTC(), params.ExpiresAt.UTC()).Scan(
		&view.SessionID, &view.UserID, &view.AuthMethod, &view.WebAuthnCredentialID, &view.CreatedAt, &view.ExpiresAt,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, "SELECT username, display_name FROM users WHERE id = $1", params.UserID).Scan(&view.Username, &view.DisplayName); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &view, nil
}

func (r *PostgresRepository) AuthenticateUserSession(ctx context.Context, tokenHash [32]byte, now time.Time) (*auth.AuthenticatedSession, error) {
	var res auth.AuthenticatedSession
	var revokedAt *time.Time
	err := r.pool.QueryRow(ctx, `
		SELECT s.id::text, s.user_id::text, s.auth_method, s.webauthn_credential_id::text, s.created_at, s.expires_at, s.revoked_at,
			u.username, u.display_name, u.webauthn_user_handle, u.status, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
	`, tokenHash[:]).Scan(
		&res.Session.SessionID, &res.Session.UserID, &res.Session.AuthMethod, &res.Session.WebAuthnCredentialID,
		&res.Session.CreatedAt, &res.Session.ExpiresAt, &revokedAt,
		&res.User.Username, &res.User.DisplayName, &res.User.WebAuthnUserHandle, &res.User.Status, &res.User.CreatedAt, &res.User.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrSessionNotFound
		}
		return nil, err
	}
	res.User.ID = res.Session.UserID
	res.Session.Username = res.User.Username
	res.Session.DisplayName = res.User.DisplayName
	if revokedAt != nil {
		return nil, auth.ErrSessionRevoked
	}
	if !now.UTC().Before(res.Session.ExpiresAt) {
		return nil, auth.ErrSessionExpired
	}
	if res.User.Status != "ACTIVE" {
		return nil, auth.ErrForbidden
	}
	_, _ = r.pool.Exec(ctx, "UPDATE sessions SET last_active_at = $2 WHERE id = $1", res.Session.SessionID, now.UTC())
	return &res, nil
}

func (r *PostgresRepository) RotateUserSession(ctx context.Context, oldSessionID, newSessionID string, newTokenHash [32]byte, now, newExpiresAt time.Time) (*auth.SessionView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var userID, authMethod string
	var credID *string
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT user_id::text, auth_method, webauthn_credential_id::text, revoked_at
		FROM sessions WHERE id = $1 FOR UPDATE
	`, oldSessionID).Scan(&userID, &authMethod, &credID, &revokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrSessionNotFound
		}
		return nil, err
	}
	if revokedAt != nil {
		return nil, auth.ErrSessionRevoked
	}
	ts := now.UTC()
	if _, err := tx.Exec(ctx, "UPDATE sessions SET revoked_at = $2, revoke_reason = 'rotated' WHERE id = $1", oldSessionID, ts); err != nil {
		return nil, err
	}
	var view auth.SessionView
	err = tx.QueryRow(ctx, `
		INSERT INTO sessions (
			id, user_id, token_hash, auth_method, webauthn_credential_id, rotated_from_session_id, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text, user_id::text, auth_method, webauthn_credential_id::text, created_at, expires_at
	`, newSessionID, userID, newTokenHash[:], authMethod, credID, oldSessionID, ts, newExpiresAt.UTC()).Scan(
		&view.SessionID, &view.UserID, &view.AuthMethod, &view.WebAuthnCredentialID, &view.CreatedAt, &view.ExpiresAt,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, "SELECT username, display_name FROM users WHERE id = $1", userID).Scan(&view.Username, &view.DisplayName); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &view, nil
}

func (r *PostgresRepository) RevokeUserSession(ctx context.Context, sessionID, userID, reason string, now time.Time) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE sessions SET revoked_at = $3, revoke_reason = $4
		WHERE id = $1 AND user_id = $2
	`, sessionID, userID, now.UTC(), strings.TrimSpace(reason))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrSessionNotFound
	}
	return nil
}

func (r *PostgresRepository) UpsertKeyMetadata(ctx context.Context, meta auth.KeyMetadataRecord) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO cryptographic_keys (
			key_id, purpose, key_version, algorithm, public_fingerprint_sha256, status, activated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (key_id) DO UPDATE SET status = EXCLUDED.status
	`, meta.KeyID, meta.Purpose, meta.KeyVersion, meta.Algorithm, meta.PublicFingerprintSHA256[:], meta.Status, meta.ActivatedAt)
	return err
}

// CreateMissionWithVersionTx atomically persists a Mission and its canonical initial MissionVersion.
func (r *PostgresRepository) CreateMissionWithVersionTx(ctx context.Context, m auth.MissionRecord, mv auth.MissionVersionRecord) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `
		INSERT INTO missions (
			mission_id, owner_user_id, agent_id, purpose, current_version, status, currency,
			max_item_price_paise, max_total_paise, spent_paise, held_paise,
			max_qty_per_tx, max_total_qty, qty_bought, qty_held,
			verified_merchants_only, first_time_merchant_requires_approval, max_price_drift_bps,
			fee_policy, velocity_window_secs, velocity_ask_after, velocity_block_after,
			valid_from, expires_at, permit_ttl_secs, require_ap2_evidence
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26
		)
	`,
		m.MissionID, m.OwnerUserID, m.AgentID, m.Purpose, m.CurrentVersion, m.Status, m.Currency,
		m.MaxItemPricePaise, m.MaxTotalPaise, m.SpentPaise, m.HeldPaise,
		m.MaxQtyPerTx, m.MaxTotalQty, m.QtyBought, m.QtyHeld,
		m.VerifiedMerchantsOnly, m.FirstTimeMerchantRequiresApprov, m.MaxPriceDriftBps,
		m.FeePolicy, m.VelocityWindowSecs, m.VelocityAskAfter, m.VelocityBlockAfter,
		m.ValidFrom.UTC(), m.ExpiresAt.UTC(), m.PermitTTLSecs, m.RequireAP2Evidence,
	)
	if err != nil {
		return err
	}

	var apprHMAC []byte
	if mv.ApprovalHMAC != nil {
		apprHMAC = mv.ApprovalHMAC[:]
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO mission_versions (
			mission_id, version, canonical_mission_json, canonical_digest_sha256,
			approval_hmac, approval_key_id, approved_by_user_id, approved_by_session_id, approved_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
	`,
		mv.MissionID, mv.Version, mv.CanonicalMissionJSON, mv.CanonicalDigestSHA256[:],
		apprHMAC, mv.ApprovalKeyID, mv.ApprovedByUserID, mv.ApprovedBySessionID, mv.ApprovedAt,
	)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ReserveMissionHoldAndInsertPermitTx establishes the Batch-2-ready atomic authorization boundary:
// budget/quantity hold + payment_attempt + optional AP2 leaf consumption + permit + audit event in ONE tx.
func (r *PostgresRepository) ReserveMissionHoldAndInsertPermitTx(ctx context.Context, p auth.AtomicHoldAndPermitParams) (int64, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	nowUTC := p.Now.UTC()
	tag, err := tx.Exec(ctx, `
		UPDATE missions
		SET held_paise = held_paise + $1,
		    qty_held = qty_held + $2,
		    updated_at = now()
		WHERE mission_id = $3
		  AND agent_id = $4
		  AND status = 'ACTIVE'
		  AND current_version = $5
		  AND $6 BETWEEN valid_from AND expires_at
		  AND spent_paise + held_paise + $1 <= max_total_paise
		  AND qty_bought + qty_held + $2 <= max_total_qty
	`, p.AmountPaise, p.Quantity, p.MissionID, p.AgentID, p.MissionVersion, nowUTC)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, auth.ErrMissionHoldRejected
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO payment_attempts (
			attempt_id, tx_id, agent_id, idempotency_key, request_fingerprint_sha256,
			mission_id, mission_version, merchant_id, payee_id, order_id, checkout_hash,
			amount_paise, quantity, currency, decision, state, reason_codes, ap2_closed_leaf_hash
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'ALLOW','HELD',$15,$16
		)
	`,
		p.AttemptID, p.TxID, p.AgentID, p.IdempotencyKey, p.RequestFingerprintSHA256[:],
		p.MissionID, p.MissionVersion, p.MerchantID, p.PayeeID, p.OrderID, p.CheckoutHash,
		p.AmountPaise, p.Quantity, p.Currency, p.ReasonCodes, p.AP2ClosedLeafHash,
	)
	if err != nil {
		return 0, err
	}

	if p.AP2ClosedLeafHash != nil && *p.AP2ClosedLeafHash != "" {
		if _, err := tx.Exec(ctx, `
			INSERT INTO consumed_ap2_mandates (closed_payment_leaf_hash, attempt_id, agent_id)
			VALUES ($1, $2, $3)
		`, *p.AP2ClosedLeafHash, p.AttemptID, p.AgentID); err != nil {
			return 0, err
		}
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO permits (
			permit_id, attempt_id, tx_id, mission_id, mission_version, agent_id,
			merchant_id, payee_id, authorized_amount_paise, authorized_quantity,
			currency, checkout_hash, canonical_digest_sha256, hmac_tag, signing_key_id,
			state, retry_prohibited, issued_at, expires_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'ISSUED',FALSE,$16,$17
		)
	`,
		p.PermitID, p.AttemptID, p.TxID, p.MissionID, p.MissionVersion, p.AgentID,
		p.MerchantID, p.PayeeID, p.AmountPaise, p.Quantity,
		p.Currency, p.CheckoutHash, p.PermitCanonicalDigest[:], p.PermitHMACTag[:], p.PermitSigningKeyID,
		nowUTC, p.PermitExpiresAt.UTC(),
	)
	if err != nil {
		return 0, err
	}

	var seqNo int64
	err = tx.QueryRow(ctx, `
		SELECT payguard_append_audit_event($1,$2,'AGENT',$3,$4,$5,$6,$7,$8,$9)
	`,
		p.AuditEventID, p.AuditEventType, p.AgentID, p.MissionID, p.AttemptID,
		p.AuditEventJSON, p.ReasonCodes, p.AuditPrevHash[:], p.AuditCurrHash[:],
	).Scan(&seqNo)
	if err != nil {
		return 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return seqNo, nil
}
