package db

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kynex/gateway/internal/auth"
	"github.com/kynex/gateway/internal/crypto"
	"github.com/kynex/gateway/internal/lifecycle"
	"github.com/kynex/gateway/internal/provider"
	"github.com/kynex/gateway/internal/recovery"
	"github.com/kynex/gateway/internal/worker"
)

var (
	ErrNotFound             = errors.New("resource not found")
	ErrForbidden            = errors.New("forbidden: ownership check failed")
	ErrInvalidTransition    = errors.New("invalid state transition")
	ErrMissionVersionStale  = errors.New("mission version or digest mismatch")
	ErrMerchantExists       = errors.New("merchant already exists")
	ErrMerchantKeyExists    = errors.New("merchant key already exists")
	ErrMerchantKeyNotFound  = errors.New("merchant key not found")
	ErrMissionAlreadyExists = errors.New("mission already exists")
)

type AuditEventInput struct {
	EventType   string
	ActorType   string
	ActorID     *string
	MissionID   *string
	AttemptID   *string
	ReasonCodes []string
	Payload     any
	Now         time.Time
}

// appendChainedAuditEventTx MUST be called LAST inside a transaction (after all domain row locks)
// to lock audit_chain_state, compute H_n = SHA256(H_(n-1) || Canonical(Event_n)), and append atomically.
func appendChainedAuditEventTx(ctx context.Context, tx pgx.Tx, ev AuditEventInput) (int64, error) {
	var lastSeq int64
	var lastHashRaw []byte
	if err := tx.QueryRow(ctx, "SELECT last_seq_no, last_hash FROM kynex_lock_audit_head()").Scan(&lastSeq, &lastHashRaw); err != nil {
		return 0, fmt.Errorf("lock audit head: %w", err)
	}
	var prevHash [32]byte
	copy(prevHash[:], lastHashRaw)

	seqNo := lastSeq + 1
	eventID, err := newUUIDv4()
	if err != nil {
		return 0, err
	}
	ts := ev.Now.UTC().Truncate(time.Microsecond)
	if ev.Now.IsZero() {
		ts = time.Now().UTC().Truncate(time.Microsecond)
	}
	reasons := ev.ReasonCodes
	if reasons == nil {
		reasons = []string{}
	}
	payload := ev.Payload
	if payload == nil {
		payload = map[string]any{}
	}

	env := crypto.CanonicalAuditEventV1{
		SchemaVersion:  crypto.CanonicalAuditEventV1Schema,
		SeqNo:          seqNo,
		EventID:        eventID,
		EventType:      ev.EventType,
		ActorType:      ev.ActorType,
		ActorID:        ev.ActorID,
		MissionID:      ev.MissionID,
		AttemptID:      ev.AttemptID,
		ServerUnixNano: ts.UnixNano(),
		ReasonCodes:    reasons,
		Payload:        payload,
	}
	canonBytes, err := crypto.CanonicalMarshal(env)
	if err != nil {
		return 0, fmt.Errorf("canonicalize audit event: %w", err)
	}
	currHash := crypto.ComputeAuditHash(prevHash, canonBytes)

	var insertedSeq int64
	err = tx.QueryRow(ctx, `
		SELECT kynex_append_audit_event_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	`,
		seqNo, eventID, ev.EventType, ev.ActorType, ev.ActorID, ev.MissionID, ev.AttemptID,
		ts, canonBytes, canonBytes, reasons, prevHash[:], currHash[:],
	).Scan(&insertedSeq)
	if err != nil {
		return 0, fmt.Errorf("append audit event v2: %w", err)
	}
	return insertedSeq, nil
}

// ListActiveAgents returns persisted active agents so a restarted gateway can restore worker bindings.
func (r *PostgresRepository) ListActiveAgents(ctx context.Context) ([]auth.AgentIdentity, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT agent_id, owner_user_id::text, display_name, require_ed25519, ap2_public_jwk, status
		FROM agents
		WHERE status = 'ACTIVE'
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auth.AgentIdentity
	for rows.Next() {
		var a auth.AgentIdentity
		var jwk []byte
		if err := rows.Scan(&a.AgentID, &a.OwnerUserID, &a.DisplayName, &a.RequireEd25519, &jwk, &a.Status); err != nil {
			return nil, err
		}
		if len(jwk) > 0 {
			a.AP2PublicJWK = json.RawMessage(jwk)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ── Trusted Merchant & Key Registry ─────────────────────────────────────────────────────

type MerchantView struct {
	MerchantID         string            `json:"merchant_id"`
	DisplayName        string            `json:"display_name"`
	CanonicalDomain    string            `json:"canonical_domain"`
	AllowedSubdomains  []string          `json:"allowed_subdomains"`
	RegisteredPayeeID  string            `json:"registered_payee_id"`
	VerificationStatus string            `json:"verification_status"`
	OnboardingPolicy   string            `json:"onboarding_policy"`
	AP2PublicJWK       json.RawMessage   `json:"ap2_public_jwk,omitempty"`
	Status             string            `json:"status"`
	Keys               []MerchantKeyView `json:"keys"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

type MerchantKeyView struct {
	KeyID                string     `json:"key_id"`
	MerchantID           string     `json:"merchant_id"`
	KeyVersion           uint32     `json:"key_version"`
	Algorithm            string     `json:"algorithm"`
	PublicKeyBytes       []byte     `json:"-"`
	PublicKeyFingerprint string     `json:"public_key_fingerprint_sha256"`
	Status               string     `json:"status"`
	CreatedAt            time.Time  `json:"created_at"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	RotatedAt            *time.Time `json:"rotated_at,omitempty"`
	RevokedAt            *time.Time `json:"revoked_at,omitempty"`
	RevokeReason         string     `json:"revoke_reason,omitempty"`
}

type CreateMerchantParams struct {
	MerchantID         string
	DisplayName        string
	CanonicalDomain    string
	AllowedSubdomains  []string
	RegisteredPayeeID  string
	VerificationStatus string
	OnboardingPolicy   string
	AP2PublicJWK       json.RawMessage
	InitialKeyID       string
	InitialPublicKey   ed25519.PublicKey
	KeyExpiresAt       *time.Time
	ActorID            string
	Now                time.Time
}

func (r *PostgresRepository) CreateMerchantWithKeyTx(ctx context.Context, p CreateMerchantParams) (*MerchantView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	ts := p.Now.UTC()
	subs := p.AllowedSubdomains
	if subs == nil {
		subs = []string{}
	}
	verStatus := p.VerificationStatus
	if verStatus == "" {
		verStatus = "VERIFIED"
	}
	policy := p.OnboardingPolicy
	if policy == "" {
		policy = "EXPLICIT_ADMIN_VERIFIED"
	}
	var jwkVal any
	if len(p.AP2PublicJWK) > 0 {
		jwkVal = []byte(p.AP2PublicJWK)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO merchants (
			merchant_id, display_name, canonical_domain, allowed_subdomains,
			registered_payee_id, verification_status, onboarding_policy, ap2_public_jwk,
			status, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'ACTIVE',$9,$9)
	`, p.MerchantID, p.DisplayName, strings.ToLower(p.CanonicalDomain), subs, p.RegisteredPayeeID, verStatus, policy, jwkVal, ts)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrMerchantExists
		}
		return nil, err
	}

	var keys []MerchantKeyView
	if len(p.InitialPublicKey) == ed25519.PublicKeySize {
		keyID := p.InitialKeyID
		if keyID == "" {
			keyID = p.MerchantID + "-ed25519-v1"
		}
		pubCopy := append([]byte(nil), p.InitialPublicKey...)
		fp := sha256.Sum256(pubCopy)
		_, err = tx.Exec(ctx, `
			INSERT INTO merchant_keys (
				key_id, merchant_id, key_version, algorithm, public_key_bytes,
				public_key_fingerprint, status, created_at, expires_at
			) VALUES ($1,$2,1,'ED25519',$3,$4,'ACTIVE',$5,$6)
		`, keyID, p.MerchantID, pubCopy, fp[:], ts, p.KeyExpiresAt)
		if err != nil {
			if isUniqueViolation(err) {
				return nil, ErrMerchantKeyExists
			}
			return nil, err
		}
		keys = append(keys, MerchantKeyView{
			KeyID:                keyID,
			MerchantID:           p.MerchantID,
			KeyVersion:           1,
			Algorithm:            "ED25519",
			PublicKeyBytes:       pubCopy,
			PublicKeyFingerprint: hex.EncodeToString(fp[:]),
			Status:               "ACTIVE",
			CreatedAt:            ts,
			ExpiresAt:            p.KeyExpiresAt,
		})
	}

	actor := p.ActorID
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MERCHANT_ONBOARDED",
		ActorType: "ADMIN",
		ActorID:   &actor,
		Payload: map[string]any{
			"merchant_id":         p.MerchantID,
			"canonical_domain":    strings.ToLower(p.CanonicalDomain),
			"registered_payee_id": p.RegisteredPayeeID,
			"verification_status": verStatus,
		},
		Now: ts,
	}); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &MerchantView{
		MerchantID:         p.MerchantID,
		DisplayName:        p.DisplayName,
		CanonicalDomain:    strings.ToLower(p.CanonicalDomain),
		AllowedSubdomains:  subs,
		RegisteredPayeeID:  p.RegisteredPayeeID,
		VerificationStatus: verStatus,
		OnboardingPolicy:   policy,
		AP2PublicJWK:       p.AP2PublicJWK,
		Status:             "ACTIVE",
		Keys:               keys,
		CreatedAt:          ts,
		UpdatedAt:          ts,
	}, nil
}

func (r *PostgresRepository) GetMerchantWithKeys(ctx context.Context, merchantID string) (*MerchantView, error) {
	var m MerchantView
	var jwk []byte
	err := r.pool.QueryRow(ctx, `
		SELECT merchant_id, display_name, canonical_domain, allowed_subdomains,
		       registered_payee_id, verification_status, onboarding_policy,
		       ap2_public_jwk, status, created_at, updated_at
		FROM merchants WHERE merchant_id = $1
	`, merchantID).Scan(
		&m.MerchantID, &m.DisplayName, &m.CanonicalDomain, &m.AllowedSubdomains,
		&m.RegisteredPayeeID, &m.VerificationStatus, &m.OnboardingPolicy,
		&jwk, &m.Status, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if len(jwk) > 0 {
		m.AP2PublicJWK = json.RawMessage(jwk)
	}
	rows, err := r.pool.Query(ctx, `
		SELECT key_id, merchant_id, key_version, algorithm, public_key_bytes,
		       public_key_fingerprint, status, created_at, expires_at, rotated_at,
		       revoked_at, COALESCE(revoke_reason, '')
		FROM merchant_keys WHERE merchant_id = $1 ORDER BY key_version ASC
	`, merchantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k MerchantKeyView
		var fp []byte
		if err := rows.Scan(&k.KeyID, &k.MerchantID, &k.KeyVersion, &k.Algorithm, &k.PublicKeyBytes, &fp, &k.Status, &k.CreatedAt, &k.ExpiresAt, &k.RotatedAt, &k.RevokedAt, &k.RevokeReason); err != nil {
			return nil, err
		}
		k.PublicKeyFingerprint = hex.EncodeToString(fp)
		m.Keys = append(m.Keys, k)
	}
	return &m, rows.Err()
}

func (r *PostgresRepository) AddMerchantKeyTx(ctx context.Context, merchantID, keyID string, pub ed25519.PublicKey, expiresAt *time.Time, actorID string, now time.Time) (*MerchantKeyView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var exists int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM merchants WHERE merchant_id = $1 FOR UPDATE", merchantID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var nextVer uint32
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(key_version), 0) + 1 FROM merchant_keys WHERE merchant_id = $1", merchantID).Scan(&nextVer); err != nil {
		return nil, err
	}
	ts := now.UTC()
	pubCopy := append([]byte(nil), pub...)
	fp := sha256.Sum256(pubCopy)
	_, err = tx.Exec(ctx, `
		INSERT INTO merchant_keys (key_id, merchant_id, key_version, algorithm, public_key_bytes, public_key_fingerprint, status, created_at, expires_at)
		VALUES ($1,$2,$3,'ED25519',$4,$5,'ACTIVE',$6,$7)
	`, keyID, merchantID, nextVer, pubCopy, fp[:], ts, expiresAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrMerchantKeyExists
		}
		return nil, err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MERCHANT_KEY_ADDED",
		ActorType: "ADMIN",
		ActorID:   &actorID,
		Payload:   map[string]any{"merchant_id": merchantID, "key_id": keyID, "key_version": nextVer},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &MerchantKeyView{
		KeyID: keyID, MerchantID: merchantID, KeyVersion: nextVer, Algorithm: "ED25519",
		PublicKeyBytes: pubCopy, PublicKeyFingerprint: hex.EncodeToString(fp[:]),
		Status: "ACTIVE", CreatedAt: ts, ExpiresAt: expiresAt,
	}, nil
}

func (r *PostgresRepository) RotateMerchantKeyTx(ctx context.Context, merchantID, oldKeyID, newKeyID string, newPub ed25519.PublicKey, expiresAt *time.Time, actorID string, now time.Time) (*MerchantKeyView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var exists int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM merchants WHERE merchant_id = $1 FOR UPDATE", merchantID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var oldStatus string
	if err := tx.QueryRow(ctx, "SELECT status FROM merchant_keys WHERE merchant_id = $1 AND key_id = $2 FOR UPDATE", merchantID, oldKeyID).Scan(&oldStatus); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrMerchantKeyNotFound
		}
		return nil, err
	}
	ts := now.UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE merchant_keys SET status = 'RETIRED', rotated_at = $3, revoke_reason = 'rotated'
		WHERE merchant_id = $1 AND key_id = $2
	`, merchantID, oldKeyID, ts); err != nil {
		return nil, err
	}
	var nextVer uint32
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(key_version), 0) + 1 FROM merchant_keys WHERE merchant_id = $1", merchantID).Scan(&nextVer); err != nil {
		return nil, err
	}
	pubCopy := append([]byte(nil), newPub...)
	fp := sha256.Sum256(pubCopy)
	if _, err := tx.Exec(ctx, `
		INSERT INTO merchant_keys (key_id, merchant_id, key_version, algorithm, public_key_bytes, public_key_fingerprint, status, created_at, expires_at)
		VALUES ($1,$2,$3,'ED25519',$4,$5,'ACTIVE',$6,$7)
	`, newKeyID, merchantID, nextVer, pubCopy, fp[:], ts, expiresAt); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrMerchantKeyExists
		}
		return nil, err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MERCHANT_KEY_ROTATED",
		ActorType: "ADMIN",
		ActorID:   &actorID,
		Payload:   map[string]any{"merchant_id": merchantID, "old_key_id": oldKeyID, "new_key_id": newKeyID, "key_version": nextVer},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &MerchantKeyView{
		KeyID: newKeyID, MerchantID: merchantID, KeyVersion: nextVer, Algorithm: "ED25519",
		PublicKeyBytes: pubCopy, PublicKeyFingerprint: hex.EncodeToString(fp[:]),
		Status: "ACTIVE", CreatedAt: ts, ExpiresAt: expiresAt,
	}, nil
}

func (r *PostgresRepository) RevokeMerchantKeyTx(ctx context.Context, merchantID, keyID, reason, actorID string, now time.Time) (*MerchantKeyView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()
	var k MerchantKeyView
	var fp []byte
	err = tx.QueryRow(ctx, `
		UPDATE merchant_keys
		SET status = 'REVOKED', revoked_at = $3, revoke_reason = $4
		WHERE merchant_id = $1 AND key_id = $2
		RETURNING key_id, merchant_id, key_version, algorithm, public_key_bytes,
		          public_key_fingerprint, status, created_at, expires_at, rotated_at, revoked_at, COALESCE(revoke_reason, '')
	`, merchantID, keyID, ts, strings.TrimSpace(reason)).Scan(
		&k.KeyID, &k.MerchantID, &k.KeyVersion, &k.Algorithm, &k.PublicKeyBytes,
		&fp, &k.Status, &k.CreatedAt, &k.ExpiresAt, &k.RotatedAt, &k.RevokedAt, &k.RevokeReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrMerchantKeyNotFound
		}
		return nil, err
	}
	k.PublicKeyFingerprint = hex.EncodeToString(fp)
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MERCHANT_KEY_REVOKED",
		ActorType: "ADMIN",
		ActorID:   &actorID,
		Payload:   map[string]any{"merchant_id": merchantID, "key_id": keyID, "reason": strings.TrimSpace(reason)},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &k, nil
}

// ── Mission Lifecycle, Versioning & Approval Integrity ──────────────────────────────────

type MissionView struct {
	MissionID                       string     `json:"mission_id"`
	OwnerUserID                     string     `json:"owner_user_id"`
	AgentID                         string     `json:"agent_id"`
	Purpose                         string     `json:"purpose"`
	CurrentVersion                  uint64     `json:"current_version"`
	CurrentDigestHex                string     `json:"current_digest_hex"`
	Approved                        bool       `json:"approved"`
	ApprovedAt                      *time.Time `json:"approved_at,omitempty"`
	Status                          string     `json:"status"`
	Currency                        string     `json:"currency"`
	MaxItemPricePaise               int64      `json:"max_item_price_paise"`
	MaxTotalPaise                   int64      `json:"max_total_paise"`
	SpentPaise                      int64      `json:"spent_paise"`
	HeldPaise                       int64      `json:"held_paise"`
	MaxQtyPerTx                     int32      `json:"max_qty_per_tx"`
	MaxTotalQty                     int32      `json:"max_total_qty"`
	QtyBought                       int32      `json:"qty_bought"`
	QtyHeld                         int32      `json:"qty_held"`
	VerifiedMerchantsOnly           bool       `json:"verified_merchants_only"`
	FirstTimeMerchantRequiresApprov bool       `json:"first_time_merchant_requires_approval"`
	MaxPriceDriftBps                int32      `json:"max_price_drift_bps"`
	FeePolicy                       string     `json:"fee_policy"`
	VelocityWindowSecs              int32      `json:"velocity_window_secs"`
	VelocityAskAfter                int32      `json:"velocity_ask_after"`
	VelocityBlockAfter              int32      `json:"velocity_block_after"`
	ValidFrom                       time.Time  `json:"valid_from"`
	ExpiresAt                       time.Time  `json:"expires_at"`
	PermitTTLSecs                   int32      `json:"permit_ttl_secs"`
	RequireAP2Evidence              bool       `json:"require_ap2_evidence"`
	RequireSellerQuote              bool       `json:"require_seller_quote"`
	CreatedAt                       time.Time  `json:"created_at"`
	UpdatedAt                       time.Time  `json:"updated_at"`
}

func computeMissionV2Canonical(m *MissionView) ([]byte, [32]byte, error) {
	payload := crypto.CanonicalMissionPayloadV2{
		SchemaVersion:                 crypto.CanonicalMissionV2,
		MissionID:                     m.MissionID,
		OwnerUserID:                   m.OwnerUserID,
		AgentID:                       m.AgentID,
		Purpose:                       m.Purpose,
		Currency:                      m.Currency,
		MaxItemPricePaise:             uint64(m.MaxItemPricePaise),
		MaxTotalExpenditurePaise:      uint64(m.MaxTotalPaise),
		MaxQuantityPerTx:              uint32(m.MaxQtyPerTx),
		MaxCumulativeQuantity:         uint32(m.MaxTotalQty),
		Version:                       m.CurrentVersion,
		VerifiedMerchantsOnly:         m.VerifiedMerchantsOnly,
		FirstTimeMerchantRequiresAppr: m.FirstTimeMerchantRequiresApprov,
		MaxPriceDriftBps:              uint32(m.MaxPriceDriftBps),
		FeePolicy:                     m.FeePolicy,
		VelocityWindowSecs:            int64(m.VelocityWindowSecs),
		VelocityAskAfterRequests:      uint64(m.VelocityAskAfter),
		VelocityBlockAfterRequests:    uint64(m.VelocityBlockAfter),
		ValidFromUnixTS:               m.ValidFrom.UTC().Unix(),
		ValidUntilUnixTS:              m.ExpiresAt.UTC().Unix(),
		PermitTTLSecs:                 int64(m.PermitTTLSecs),
		RequireAP2Evidence:            m.RequireAP2Evidence,
		RequireSellerQuote:            m.RequireSellerQuote,
	}
	b, err := crypto.CanonicalMarshal(payload)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return b, sha256.Sum256(b), nil
}

func (r *PostgresRepository) CreateMissionDraftTx(ctx context.Context, m MissionView, now time.Time) (*MissionView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	ts := now.UTC()
	m.CurrentVersion = 1
	m.Status = lifecycle.MissionDraft
	m.SpentPaise, m.HeldPaise, m.QtyBought, m.QtyHeld = 0, 0, 0, 0
	m.Approved = false
	m.CreatedAt, m.UpdatedAt = ts, ts

	canonBytes, digest, err := computeMissionV2Canonical(&m)
	if err != nil {
		return nil, err
	}
	m.CurrentDigestHex = hex.EncodeToString(digest[:])

	_, err = tx.Exec(ctx, `
		INSERT INTO missions (
			mission_id, owner_user_id, agent_id, purpose, current_version, status, currency,
			max_item_price_paise, max_total_paise, spent_paise, held_paise,
			max_qty_per_tx, max_total_qty, qty_bought, qty_held,
			verified_merchants_only, first_time_merchant_requires_approval, max_price_drift_bps,
			fee_policy, velocity_window_secs, velocity_ask_after, velocity_block_after,
			valid_from, expires_at, permit_ttl_secs, require_ap2_evidence, require_seller_quote,
			created_at, updated_at
		) VALUES (
			$1,$2,$3,$4,1,'DRAFT',$5,$6,$7,0,0,$8,$9,0,0,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$22
		)
	`,
		m.MissionID, m.OwnerUserID, m.AgentID, m.Purpose, m.Currency,
		m.MaxItemPricePaise, m.MaxTotalPaise, m.MaxQtyPerTx, m.MaxTotalQty,
		m.VerifiedMerchantsOnly, m.FirstTimeMerchantRequiresApprov, m.MaxPriceDriftBps,
		m.FeePolicy, m.VelocityWindowSecs, m.VelocityAskAfter, m.VelocityBlockAfter,
		m.ValidFrom.UTC(), m.ExpiresAt.UTC(), m.PermitTTLSecs, m.RequireAP2Evidence, m.RequireSellerQuote, ts,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrMissionAlreadyExists
		}
		return nil, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO mission_versions (mission_id, version, canonical_mission_json, canonical_digest_sha256, created_at)
		VALUES ($1, 1, $2, $3, $4)
	`, m.MissionID, canonBytes, digest[:], ts); err != nil {
		return nil, err
	}

	owner := m.OwnerUserID
	mid := m.MissionID
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MISSION_CREATED",
		ActorType: "USER",
		ActorID:   &owner,
		MissionID: &mid,
		Payload:   map[string]any{"version": 1, "digest_hex": m.CurrentDigestHex, "agent_id": m.AgentID, "status": "DRAFT"},
		Now:       ts,
	}); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &m, nil
}

func scanMissionView(row pgx.Row) (*MissionView, error) {
	var m MissionView
	var digest []byte
	var approvalHMAC []byte
	err := row.Scan(
		&m.MissionID, &m.OwnerUserID, &m.AgentID, &m.Purpose, &m.CurrentVersion, &m.Status, &m.Currency,
		&m.MaxItemPricePaise, &m.MaxTotalPaise, &m.SpentPaise, &m.HeldPaise,
		&m.MaxQtyPerTx, &m.MaxTotalQty, &m.QtyBought, &m.QtyHeld,
		&m.VerifiedMerchantsOnly, &m.FirstTimeMerchantRequiresApprov, &m.MaxPriceDriftBps,
		&m.FeePolicy, &m.VelocityWindowSecs, &m.VelocityAskAfter, &m.VelocityBlockAfter,
		&m.ValidFrom, &m.ExpiresAt, &m.PermitTTLSecs, &m.RequireAP2Evidence, &m.RequireSellerQuote,
		&m.CreatedAt, &m.UpdatedAt, &digest, &approvalHMAC, &m.ApprovedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	m.CurrentDigestHex = hex.EncodeToString(digest)
	m.Approved = len(approvalHMAC) == 32 && m.ApprovedAt != nil
	return &m, nil
}

const selectMissionWithVersionSQL = `
	SELECT m.mission_id, m.owner_user_id::text, m.agent_id, m.purpose, m.current_version, m.status, m.currency,
	       m.max_item_price_paise, m.max_total_paise, m.spent_paise, m.held_paise,
	       m.max_qty_per_tx, m.max_total_qty, m.qty_bought, m.qty_held,
	       m.verified_merchants_only, m.first_time_merchant_requires_approval, m.max_price_drift_bps,
	       m.fee_policy, m.velocity_window_secs, m.velocity_ask_after, m.velocity_block_after,
	       m.valid_from, m.expires_at, m.permit_ttl_secs, m.require_ap2_evidence, m.require_seller_quote,
	       m.created_at, m.updated_at,
	       mv.canonical_digest_sha256, mv.approval_hmac, mv.approved_at
	FROM missions m
	JOIN mission_versions mv ON mv.mission_id = m.mission_id AND mv.version = m.current_version
`

func (r *PostgresRepository) GetMission(ctx context.Context, missionID string) (*MissionView, error) {
	return scanMissionView(r.pool.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1", missionID))
}

func (r *PostgresRepository) ListMissionsByOwner(ctx context.Context, ownerUserID string) ([]MissionView, error) {
	rows, err := r.pool.Query(ctx, selectMissionWithVersionSQL+" WHERE m.owner_user_id = $1 ORDER BY m.created_at DESC", ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MissionView
	for rows.Next() {
		mv, err := scanMissionView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *mv)
	}
	return out, rows.Err()
}

type ModifyMissionParams struct {
	MissionID                       string
	OwnerUserID                     string
	Purpose                         *string
	MaxItemPricePaise               *int64
	MaxTotalPaise                   *int64
	MaxQtyPerTx                     *int32
	MaxTotalQty                     *int32
	VerifiedMerchantsOnly           *bool
	FirstTimeMerchantRequiresApprov *bool
	MaxPriceDriftBps                *int32
	FeePolicy                       *string
	ExpiresAt                       *time.Time
	PermitTTLSecs                   *int32
	RequireAP2Evidence              *bool
	RequireSellerQuote              *bool
	Now                             time.Time
}

// ModifyMissionTx creates a new immutable Mission version, resets status to DRAFT (requiring fresh
// approval), voids all unconsumed older approvals, and aborts all un-dispatched ISSUED permits.
func (r *PostgresRepository) ModifyMissionTx(ctx context.Context, p ModifyMissionParams) (*MissionView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	cur, err := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", p.MissionID))
	if err != nil {
		return nil, err
	}
	if cur.OwnerUserID != p.OwnerUserID {
		return nil, ErrForbidden
	}
	if cur.Status == lifecycle.MissionRevoked || cur.Status == lifecycle.MissionExpired || cur.Status == lifecycle.MissionUsedUp {
		return nil, ErrInvalidTransition
	}

	if p.Purpose != nil {
		cur.Purpose = *p.Purpose
	}
	if p.MaxItemPricePaise != nil {
		cur.MaxItemPricePaise = *p.MaxItemPricePaise
	}
	if p.MaxTotalPaise != nil {
		cur.MaxTotalPaise = *p.MaxTotalPaise
	}
	if p.MaxQtyPerTx != nil {
		cur.MaxQtyPerTx = *p.MaxQtyPerTx
	}
	if p.MaxTotalQty != nil {
		cur.MaxTotalQty = *p.MaxTotalQty
	}
	if p.VerifiedMerchantsOnly != nil {
		cur.VerifiedMerchantsOnly = *p.VerifiedMerchantsOnly
	}
	if p.FirstTimeMerchantRequiresApprov != nil {
		cur.FirstTimeMerchantRequiresApprov = *p.FirstTimeMerchantRequiresApprov
	}
	if p.MaxPriceDriftBps != nil {
		cur.MaxPriceDriftBps = *p.MaxPriceDriftBps
	}
	if p.FeePolicy != nil {
		cur.FeePolicy = *p.FeePolicy
	}
	if p.ExpiresAt != nil {
		cur.ExpiresAt = p.ExpiresAt.UTC()
	}
	if p.PermitTTLSecs != nil {
		cur.PermitTTLSecs = *p.PermitTTLSecs
	}
	if p.RequireAP2Evidence != nil {
		cur.RequireAP2Evidence = *p.RequireAP2Evidence
	}
	if p.RequireSellerQuote != nil {
		cur.RequireSellerQuote = *p.RequireSellerQuote
	}

	if cur.SpentPaise+cur.HeldPaise > cur.MaxTotalPaise || cur.QtyBought+cur.QtyHeld > cur.MaxTotalQty {
		return nil, errors.New("new limits cannot be below already spent/held totals")
	}

	ts := p.Now.UTC()
	oldVer := cur.CurrentVersion
	cur.CurrentVersion = oldVer + 1
	cur.Status = lifecycle.MissionDraft
	cur.Approved = false
	cur.ApprovedAt = nil
	cur.UpdatedAt = ts

	canonBytes, digest, err := computeMissionV2Canonical(cur)
	if err != nil {
		return nil, err
	}
	cur.CurrentDigestHex = hex.EncodeToString(digest[:])

	if _, err := tx.Exec(ctx, `
		UPDATE missions SET
			purpose = $2, current_version = $3, status = 'DRAFT',
			max_item_price_paise = $4, max_total_paise = $5,
			max_qty_per_tx = $6, max_total_qty = $7,
			verified_merchants_only = $8, first_time_merchant_requires_approval = $9,
			max_price_drift_bps = $10, fee_policy = $11, expires_at = $12,
			permit_ttl_secs = $13, require_ap2_evidence = $14, require_seller_quote = $15,
			updated_at = $16
		WHERE mission_id = $1
	`,
		cur.MissionID, cur.Purpose, cur.CurrentVersion,
		cur.MaxItemPricePaise, cur.MaxTotalPaise,
		cur.MaxQtyPerTx, cur.MaxTotalQty,
		cur.VerifiedMerchantsOnly, cur.FirstTimeMerchantRequiresApprov,
		cur.MaxPriceDriftBps, cur.FeePolicy, cur.ExpiresAt,
		cur.PermitTTLSecs, cur.RequireAP2Evidence, cur.RequireSellerQuote,
		ts,
	); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO mission_versions (mission_id, version, canonical_mission_json, canonical_digest_sha256, created_at)
		VALUES ($1, $2, $3, $4, $5)
	`, cur.MissionID, cur.CurrentVersion, canonBytes, digest[:], ts); err != nil {
		return nil, err
	}

	// Void all unconsumed approvals bound to prior versions.
	if _, err := tx.Exec(ctx, `
		UPDATE approvals SET voided_at = $2
		WHERE mission_id = $1 AND consumed_at IS NULL AND voided_at IS NULL
	`, cur.MissionID, ts); err != nil {
		return nil, err
	}

	// Abort all un-dispatched ISSUED permits and release their holds.
	releasedPaise, releasedQty, err := abortIssuedPermitsForMissionTx(ctx, tx, cur.MissionID, ts)
	if err != nil {
		return nil, err
	}
	cur.HeldPaise -= releasedPaise
	cur.QtyHeld -= releasedQty

	owner := p.OwnerUserID
	mid := cur.MissionID
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MISSION_MODIFIED",
		ActorType: "USER",
		ActorID:   &owner,
		MissionID: &mid,
		Payload: map[string]any{
			"old_version":    oldVer,
			"new_version":    cur.CurrentVersion,
			"new_digest_hex": cur.CurrentDigestHex,
			"released_paise": releasedPaise,
			"released_qty":   releasedQty,
		},
		Now: ts,
	}); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return cur, nil
}

func abortIssuedPermitsForMissionTx(ctx context.Context, tx pgx.Tx, missionID string, now time.Time) (int64, int32, error) {
	rows, err := tx.Query(ctx, `
		UPDATE permits
		SET state = 'ABORTED_ON_REVOCATION', updated_at = $2
		WHERE mission_id = $1 AND state = 'ISSUED'
		RETURNING attempt_id::text, tx_id, permit_id, authorized_amount_paise, authorized_quantity
	`, missionID, now.UTC())
	if err != nil {
		return 0, 0, err
	}
	type aborted struct {
		attemptID string
		txID      string
		permitID  string
		amount    int64
		qty       int32
	}
	var list []aborted
	for rows.Next() {
		var a aborted
		if err := rows.Scan(&a.attemptID, &a.txID, &a.permitID, &a.amount, &a.qty); err != nil {
			rows.Close()
			return 0, 0, err
		}
		list = append(list, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	var totalPaise int64
	var totalQty int32
	for _, a := range list {
		if _, err := tx.Exec(ctx, `
			UPDATE payment_attempts SET state = 'ABORTED', updated_at = $2
			WHERE attempt_id = $1 AND state = 'HELD'
		`, a.attemptID, now.UTC()); err != nil {
			return 0, 0, err
		}
		pid := a.permitID
		if err := appendEvidenceEventTx(ctx, tx, a.attemptID, a.txID, &pid,
			"permit_aborted:"+a.permitID, "PERMIT_ABORTED", "GO_GATEWAY",
			now.UTC(), now.UTC(), map[string]any{
				"permit_id":     a.permitID,
				"permit_state":  lifecycle.PermitAbortedOnRevocation,
				"attempt_state": lifecycle.AttemptAborted,
				"reason":        "MISSION_MODIFIED_OR_REVOKED",
			}); err != nil {
			return 0, 0, err
		}
		totalPaise += a.amount
		totalQty += a.qty
	}
	if totalPaise > 0 || totalQty > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE missions
			SET held_paise = GREATEST(held_paise - $2, 0),
			    qty_held = GREATEST(qty_held - $3, 0),
			    updated_at = $4
			WHERE mission_id = $1
		`, missionID, totalPaise, totalQty, now.UTC()); err != nil {
			return 0, 0, err
		}
	}
	return totalPaise, totalQty, nil
}

func (r *PostgresRepository) ApproveAndActivateMissionTx(ctx context.Context, missionID, ownerUserID, sessionID string, expectedVersion uint64, expectedDigestHex, keyID string, approvalHMAC [32]byte, now time.Time) (*MissionView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	cur, err := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", missionID))
	if err != nil {
		return nil, err
	}
	if cur.OwnerUserID != ownerUserID {
		return nil, ErrForbidden
	}
	if cur.Status != lifecycle.MissionDraft && cur.Status != lifecycle.MissionPaused {
		return nil, ErrInvalidTransition
	}
	if cur.CurrentVersion != expectedVersion || cur.CurrentDigestHex != expectedDigestHex {
		return nil, ErrMissionVersionStale
	}
	ts := now.UTC()
	if !ts.Before(cur.ExpiresAt) {
		return nil, errors.New("cannot activate an expired mission")
	}

	tag, err := tx.Exec(ctx, `
		UPDATE mission_versions
		SET approval_hmac = $3, approval_key_id = $4, approved_by_user_id = $5, approved_by_session_id = $6, approved_at = $7
		WHERE mission_id = $1 AND version = $2 AND approved_at IS NULL
	`, missionID, expectedVersion, approvalHMAC[:], keyID, ownerUserID, sessionID, ts)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		// Allow re-activating a PAUSED mission whose current version is already approved.
		if !cur.Approved {
			return nil, ErrMissionVersionStale
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE missions SET status = 'ACTIVE', updated_at = $2 WHERE mission_id = $1
	`, missionID, ts); err != nil {
		return nil, err
	}

	cur.Status = lifecycle.MissionActive
	cur.Approved = true
	cur.ApprovedAt = &ts
	cur.UpdatedAt = ts

	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MISSION_APPROVED_AND_ACTIVATED",
		ActorType: "USER",
		ActorID:   &ownerUserID,
		MissionID: &missionID,
		Payload:   map[string]any{"version": expectedVersion, "digest_hex": expectedDigestHex, "key_id": keyID},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return cur, nil
}

func (r *PostgresRepository) TransitionMissionStatusTx(ctx context.Context, missionID, ownerUserID, targetStatus string, now time.Time) (*MissionView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	cur, err := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", missionID))
	if err != nil {
		return nil, err
	}
	if cur.OwnerUserID != ownerUserID {
		return nil, ErrForbidden
	}
	if !lifecycle.CanTransitionMission(cur.Status, targetStatus) {
		return nil, ErrInvalidTransition
	}
	ts := now.UTC()
	if targetStatus == lifecycle.MissionActive && (!cur.Approved || !ts.Before(cur.ExpiresAt)) {
		return nil, errors.New("mission version must be approved and unexpired to activate/resume")
	}
	if _, err := tx.Exec(ctx, `UPDATE missions SET status = $2, updated_at = $3 WHERE mission_id = $1`, missionID, targetStatus, ts); err != nil {
		return nil, err
	}
	var releasedPaise int64
	var releasedQty int32
	if targetStatus == lifecycle.MissionRevoked {
		if _, err := tx.Exec(ctx, `UPDATE approvals SET voided_at = $2 WHERE mission_id = $1 AND consumed_at IS NULL AND voided_at IS NULL`, missionID, ts); err != nil {
			return nil, err
		}
		releasedPaise, releasedQty, err = abortIssuedPermitsForMissionTx(ctx, tx, missionID, ts)
		if err != nil {
			return nil, err
		}
	}
	oldStatus := cur.Status
	cur.Status = targetStatus
	cur.HeldPaise -= releasedPaise
	cur.QtyHeld -= releasedQty
	cur.UpdatedAt = ts

	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MISSION_STATUS_CHANGED",
		ActorType: "USER",
		ActorID:   &ownerUserID,
		MissionID: &missionID,
		Payload:   map[string]any{"from_status": oldStatus, "to_status": targetStatus, "version": cur.CurrentVersion, "released_paise": releasedPaise},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return cur, nil
}

// ── Transaction-level Bound Approvals ───────────────────────────────────────────────────

type CreateApprovalParams struct {
	ApprovalID       string
	MissionID        string
	OwnerUserID      string
	TxID             string
	CheckoutHash     string
	MerchantID       string
	PayeeID          string
	AmountPaise      int64
	Currency         string
	ExpiresInSeconds int64
	Now              time.Time
	SignFn           func(payload crypto.CanonicalApprovalPayloadV2) (keyID string, tag [32]byte, err error)
}

type ApprovalView struct {
	ApprovalID       string    `json:"approval_id"`
	MissionID        string    `json:"mission_id"`
	MissionVersion   uint64    `json:"mission_version"`
	MissionDigestHex string    `json:"mission_digest_hex"`
	TxID             string    `json:"tx_id"`
	CheckoutHash     string    `json:"checkout_hash"`
	MerchantID       string    `json:"merchant_id"`
	PayeeID          string    `json:"payee_id"`
	AmountPaise      int64     `json:"amount_paise"`
	Currency         string    `json:"currency"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}

func (r *PostgresRepository) CreateTxApprovalTx(ctx context.Context, p CreateApprovalParams) (*ApprovalView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	cur, err := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", p.MissionID))
	if err != nil {
		return nil, err
	}
	if cur.OwnerUserID != p.OwnerUserID {
		return nil, ErrForbidden
	}
	if cur.Status != lifecycle.MissionActive || !cur.Approved {
		return nil, errors.New("mission must be ACTIVE and approved before issuing transaction approvals")
	}

	ts := p.Now.UTC()
	ttl := p.ExpiresInSeconds
	if ttl <= 0 || ttl > 3600 {
		ttl = 300
	}
	exp := ts.Add(time.Duration(ttl) * time.Second)
	if exp.After(cur.ExpiresAt) {
		exp = cur.ExpiresAt.UTC()
	}

	canonicalPayload := crypto.CanonicalApprovalPayloadV2{
		SchemaVersion:    crypto.CanonicalApprovalV2,
		ApprovalTokenID:  p.ApprovalID,
		MissionID:        cur.MissionID,
		MissionVersion:   cur.CurrentVersion,
		MissionDigestHex: cur.CurrentDigestHex,
		TxID:             p.TxID,
		CheckoutHash:     p.CheckoutHash,
		MerchantID:       p.MerchantID,
		PayeeID:          p.PayeeID,
		AmountPaise:      uint64(p.AmountPaise),
		Currency:         p.Currency,
		IssuedAtUnixTS:   ts.Unix(),
		ExpiresAtUnixTS:  exp.Unix(),
	}
	keyID, tag, err := p.SignFn(canonicalPayload)
	if err != nil {
		return nil, err
	}
	canonicalPayload.SigningKeyID = keyID
	canonDigest, err := crypto.CanonicalSHA256(canonicalPayload)
	if err != nil {
		return nil, err
	}
	mDigestBytes, err := hex.DecodeString(cur.CurrentDigestHex)
	if err != nil || len(mDigestBytes) != 32 {
		return nil, errors.New("invalid mission digest hex")
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO approvals (
			approval_id, mission_id, mission_version, mission_digest_sha256, tx_id,
			approved_by_user_id, checkout_hash, merchant_id, payee_id, amount_paise,
			currency, canonical_digest_sha256, hmac_tag, signing_key_id, issued_at, expires_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
	`,
		p.ApprovalID, cur.MissionID, cur.CurrentVersion, mDigestBytes, p.TxID,
		p.OwnerUserID, p.CheckoutHash, p.MerchantID, p.PayeeID, p.AmountPaise,
		p.Currency, canonDigest[:], tag[:], keyID, ts, exp,
	); err != nil {
		return nil, err
	}

	// If a paused payment_attempt already exists for this (mission_id, tx_id), record the user decision event in VPEB.
	var existingAttemptID string
	if qErr := tx.QueryRow(ctx, `
		SELECT attempt_id::text FROM payment_attempts WHERE mission_id = $1 AND tx_id = $2 LIMIT 1
	`, cur.MissionID, p.TxID).Scan(&existingAttemptID); qErr == nil && existingAttemptID != "" {
		if err := appendEvidenceEventTx(ctx, tx, existingAttemptID, p.TxID, nil,
			"approval_issued:"+p.ApprovalID, "USER_APPROVAL_ISSUED", "USER",
			ts, ts, map[string]any{
				"approval_id":   p.ApprovalID,
				"actor_user_id": p.OwnerUserID,
				"amount_paise":  p.AmountPaise,
				"currency":      p.Currency,
				"expires_at":    exp.UTC().Format(time.RFC3339),
			}); err != nil {
			return nil, err
		}
	}

	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "TX_APPROVAL_ISSUED",
		ActorType: "USER",
		ActorID:   &p.OwnerUserID,
		MissionID: &cur.MissionID,
		Payload: map[string]any{
			"approval_id":     p.ApprovalID,
			"mission_version": cur.CurrentVersion,
			"tx_id":           p.TxID,
			"amount_paise":    p.AmountPaise,
		},
		Now: ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &ApprovalView{
		ApprovalID: p.ApprovalID, MissionID: cur.MissionID, MissionVersion: cur.CurrentVersion,
		MissionDigestHex: cur.CurrentDigestHex, TxID: p.TxID, CheckoutHash: p.CheckoutHash,
		MerchantID: p.MerchantID, PayeeID: p.PayeeID, AmountPaise: p.AmountPaise,
		Currency: p.Currency, IssuedAt: ts, ExpiresAt: exp,
	}, nil
}

// ── Atomic Authorization Transaction ────────────────────────────────────────────────────

// AuthorizeOptions controls optional resumption behavior on paused ASK_USER attempts.
type AuthorizeOptions struct {
	ResumePending bool
}

type AuthorizeTxResult struct {
	Output           *worker.AuthoritativeEvalOutput
	AttemptID        string
	IsReplay         bool
	ReplayResponse   json.RawMessage
	DecisionOverride string
	ReasonOverride   []string
	AuditSeqNo       int64
}

// AuthorizeWithRustTx performs atomic, concurrency-safe PostgreSQL authorization:
// locks mission FOR UPDATE -> validates replay/tx_id/capability -> invokes Rust evaluate_authoritative
// -> atomically reserves budget/quantity, inserts payment_attempt, consumes AP2 leaf & approval,
// inserts permit, and appends chained audit event in ONE transaction.
func (r *PostgresRepository) AuthorizeWithRustTx(
	ctx context.Context,
	agentID string,
	req worker.RustAuthorizationRequest,
	now time.Time,
	evalFn func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error),
) (*AuthorizeTxResult, error) {
	return r.AuthorizeWithRustOptionsTx(ctx, agentID, req, AuthorizeOptions{}, now, evalFn)
}

// AuthorizeWithRustOptionsTx executes atomic authorization with optional safe same-tx_id
// resumption for paused ASK_USER attempts once an authenticated user approval exists.
func (r *PostgresRepository) AuthorizeWithRustOptionsTx(
	ctx context.Context,
	agentID string,
	req worker.RustAuthorizationRequest,
	opts AuthorizeOptions,
	now time.Time,
	evalFn func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error),
) (*AuthorizeTxResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	ts := now.UTC()

	// 1. Lock Mission row FIRST (strict deadlock-free lock ordering).
	var missionSnap *worker.AuthoritativeMissionPayload
	mView, mErr := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", req.MissionID))
	if mErr != nil && !errors.Is(mErr, ErrNotFound) {
		return nil, mErr
	}
	if mErr == nil {
		missionSnap = &worker.AuthoritativeMissionPayload{
			Mission: worker.RustMission{
				MissionID:                mView.MissionID,
				AgentID:                  mView.AgentID,
				Purpose:                  mView.Purpose,
				Currency:                 mView.Currency,
				MaxItemPricePaise:        uint64(mView.MaxItemPricePaise),
				MaxTotalExpenditurePaise: uint64(mView.MaxTotalPaise),
				MaxQuantityPerTx:         uint32(mView.MaxQtyPerTx),
				MaxCumulativeQuantity:    uint32(mView.MaxTotalQty),
				Status:                   mView.Status,
				Version:                  mView.CurrentVersion,
				VerifiedMerchantsOnly:    mView.VerifiedMerchantsOnly,
				FirstTimeMerchantReqAppr: mView.FirstTimeMerchantRequiresApprov,
				MaxPriceDriftBps:         uint32(mView.MaxPriceDriftBps),
				FeePolicy:                mView.FeePolicy,
				VelocityPolicy: worker.RustVelocityPolicy{
					WindowSecs:           int64(mView.VelocityWindowSecs),
					AskUserAfterRequests: uint64(mView.VelocityAskAfter),
					BlockAfterRequests:   uint64(mView.VelocityBlockAfter),
				},
				ValidFromUnixTS:    mView.ValidFrom.UTC().Unix(),
				ValidUntilUnixTS:   mView.ExpiresAt.UTC().Unix(),
				PermitTTLSecs:      int64(mView.PermitTTLSecs),
				RequireAP2Evidence: mView.RequireAP2Evidence,
				RequireSellerQuote: mView.RequireSellerQuote,
			},
			CanonicalDigestHex: mView.CurrentDigestHex,
			Approved:           mView.Approved,
			SpentPaise:         uint64(mView.SpentPaise),
			HeldPaise:          uint64(mView.HeldPaise),
			QtyBought:          uint32(mView.QtyBought),
			QtyHeld:            uint32(mView.QtyHeld),
		}
	}

	// 2. Check existing (agent_id, idempotency_key) replay inside locked tx.
	var (
		existingAttemptID string
		existingTxID      string
		existingFP        []byte
		existingRespJSON  []byte
		existingState     string
		existingDecision  string
	)
	idemErr := tx.QueryRow(ctx, `
		SELECT attempt_id::text, tx_id, request_fingerprint_sha256, COALESCE(response_json, '{}'::jsonb), state, decision
		FROM payment_attempts
		WHERE agent_id = $1 AND idempotency_key = $2
	`, agentID, req.IdempotencyKey).Scan(&existingAttemptID, &existingTxID, &existingFP, &existingRespJSON, &existingState, &existingDecision)
	resumingSameIdem := false
	if idemErr == nil {
		// Allow safe resumption when the existing attempt is paused in ASK_USER and the caller
		// is explicitly resuming or presenting a bound approval_token for the exact same tx_id.
		if existingTxID == req.TxID && existingState == lifecycle.AttemptAskUser && existingDecision == "ASK_USER" &&
			(opts.ResumePending || (req.ApprovalToken != nil && *req.ApprovalToken != "")) {
			resumingSameIdem = true
		} else if existingTxID == req.TxID && existingState == lifecycle.AttemptAborted && opts.ResumePending {
			reasons := []string{"PAYMENT_CANCELLED_BY_USER"}
			seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
				EventType:   "AUTHORIZE_RESUME_CANCELLED",
				ActorType:   "AGENT",
				ActorID:     &agentID,
				MissionID:   &req.MissionID,
				AttemptID:   &existingAttemptID,
				ReasonCodes: reasons,
				Payload:     map[string]any{"tx_id": req.TxID, "state": existingState},
				Now:         ts,
			})
			if err != nil {
				return nil, err
			}
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return &AuthorizeTxResult{
				AttemptID:        existingAttemptID,
				DecisionOverride: "BLOCK",
				ReasonOverride:   reasons,
				AuditSeqNo:       seq,
			}, nil
		}
	}
	if idemErr == nil && !resumingSameIdem {
		// Compute canonical fingerprint matching Rust's envelope for exact comparison.
		fpBytes, fpErr := computeRequestEnvelopeFP(agentID, req)
		if fpErr == nil && len(existingFP) == 32 && hex.EncodeToString(existingFP) == hex.EncodeToString(fpBytes[:]) {
			var retryProhibited bool
			_ = tx.QueryRow(ctx, "SELECT retry_prohibited FROM permits WHERE attempt_id = $1", existingAttemptID).Scan(&retryProhibited)
			if existingState == lifecycle.AttemptUnknown || existingState == lifecycle.AttemptSent || existingState == lifecycle.AttemptCaptureSent || (retryProhibited && existingState != lifecycle.AttemptSucceeded) {
				reasons := []string{"BLIND_RETRY_PROHIBITED_ON_UNKNOWN_STATE"}
				seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
					EventType:   "AUTHORIZE_RETRY_PROHIBITED",
					ActorType:   "AGENT",
					ActorID:     &agentID,
					MissionID:   &req.MissionID,
					AttemptID:   &existingAttemptID,
					ReasonCodes: reasons,
					Payload:     map[string]any{"tx_id": existingTxID, "state": existingState},
					Now:         ts,
				})
				if err != nil {
					return nil, err
				}
				if err := tx.Commit(ctx); err != nil {
					return nil, err
				}
				return &AuthorizeTxResult{
					AttemptID:        existingAttemptID,
					IsReplay:         true,
					DecisionOverride: "BLOCK",
					ReasonOverride:   reasons,
					AuditSeqNo:       seq,
				}, nil
			}
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return &AuthorizeTxResult{
				AttemptID:      existingAttemptID,
				IsReplay:       true,
				ReplayResponse: json.RawMessage(existingRespJSON),
			}, nil
		}
		reasons := []string{"DUPLICATE_KEY_PARAMETER_MISMATCH"}
		seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "AUTHORIZE_IDEMPOTENCY_MISMATCH",
			ActorType:   "AGENT",
			ActorID:     &agentID,
			MissionID:   &req.MissionID,
			AttemptID:   &existingAttemptID,
			ReasonCodes: reasons,
			Payload:     map[string]any{"tx_id": req.TxID, "idempotency_key": req.IdempotencyKey},
			Now:         ts,
		})
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &AuthorizeTxResult{
			AttemptID:        existingAttemptID,
			DecisionOverride: "BLOCK",
			ReasonOverride:   reasons,
			AuditSeqNo:       seq,
		}, nil
	}
	if !resumingSameIdem && !errors.Is(idemErr, pgx.ErrNoRows) {
		return nil, idemErr
	}

	// 3. Reject duplicate tx_id presented with a brand-new idempotency key,
	//    UNLESS it is a legitimate resumption of the same agent's paused ASK_USER attempt.
	var (
		dupAttemptID string
		dupAgentID   string
		dupMissionID string
		dupState     string
		dupDecision  string
	)
	resumingAttemptID := ""
	dupErr := tx.QueryRow(ctx, `
		SELECT attempt_id::text, agent_id, mission_id, state, decision
		FROM payment_attempts WHERE tx_id = $1 FOR UPDATE
	`, req.TxID).Scan(&dupAttemptID, &dupAgentID, &dupMissionID, &dupState, &dupDecision)
	if dupErr == nil {
		if dupAgentID == agentID && dupMissionID == req.MissionID &&
			dupState == lifecycle.AttemptAskUser && dupDecision == "ASK_USER" &&
			(opts.ResumePending || (req.ApprovalToken != nil && *req.ApprovalToken != "")) {
			resumingAttemptID = dupAttemptID
		} else if dupAgentID == agentID && dupState == lifecycle.AttemptAborted && opts.ResumePending {
			reasons := []string{"PAYMENT_CANCELLED_BY_USER"}
			seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
				EventType:   "AUTHORIZE_RESUME_CANCELLED",
				ActorType:   "AGENT",
				ActorID:     &agentID,
				MissionID:   &req.MissionID,
				AttemptID:   &dupAttemptID,
				ReasonCodes: reasons,
				Payload:     map[string]any{"tx_id": req.TxID, "state": dupState},
				Now:         ts,
			})
			if err != nil {
				return nil, err
			}
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return &AuthorizeTxResult{
				AttemptID:        dupAttemptID,
				DecisionOverride: "BLOCK",
				ReasonOverride:   reasons,
				AuditSeqNo:       seq,
			}, nil
		} else {
			reasons := []string{"DUPLICATE_TX_ID"}
			seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
				EventType:   "AUTHORIZE_DUPLICATE_TX_ID_BLOCKED",
				ActorType:   "AGENT",
				ActorID:     &agentID,
				MissionID:   &req.MissionID,
				AttemptID:   &dupAttemptID,
				ReasonCodes: reasons,
				Payload:     map[string]any{"tx_id": req.TxID, "idempotency_key": req.IdempotencyKey},
				Now:         ts,
			})
			if err != nil {
				return nil, err
			}
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return &AuthorizeTxResult{
				AttemptID:        dupAttemptID,
				DecisionOverride: "BLOCK",
				ReasonOverride:   reasons,
				AuditSeqNo:       seq,
			}, nil
		}
	} else if !errors.Is(dupErr, pgx.ErrNoRows) {
		return nil, dupErr
	}

	if resumingAttemptID != "" {
		return resumeAskUserAttemptTx(ctx, tx, resumingAttemptID, agentID, req, mView, missionSnap, nil, false, ts, evalFn)
	}

	// 4. Re-check agent active status and capability grant inside the transaction.
	var agentJWK []byte
	var agentStatus string
	if err := tx.QueryRow(ctx, "SELECT status, ap2_public_jwk FROM agents WHERE agent_id = $1", agentID).Scan(&agentStatus, &agentJWK); err != nil || agentStatus != "ACTIVE" {
		return nil, errors.New("agent inactive or not found")
	}
	if capErr := checkCapabilityTx(ctx, tx, agentID, req.MissionID, auth.CapabilityPaymentsCreate, ts); capErr != nil {
		reasons := []string{capErr.Code}
		seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "AUTHORIZE_CAPABILITY_DENIED",
			ActorType:   "AGENT",
			ActorID:     &agentID,
			MissionID:   &req.MissionID,
			ReasonCodes: reasons,
			Payload:     map[string]any{"tx_id": req.TxID},
			Now:         ts,
		})
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &AuthorizeTxResult{
			DecisionOverride: "BLOCK",
			ReasonOverride:   reasons,
			AuditSeqNo:       seq,
		}, nil
	}

	// 5. Load merchant + keys + history, approval, velocity timestamps, and AP2 leaf status.
	merchantSnap, err := loadMerchantSnapshotTx(ctx, tx, req.MerchantID)
	if err != nil {
		return nil, err
	}
	var apprSnap *worker.AuthoritativeApprovalPayload
	if req.ApprovalToken != nil && *req.ApprovalToken != "" {
		apprSnap, err = loadApprovalSnapshotForUpdateTx(ctx, tx, *req.ApprovalToken)
		if err != nil {
			return nil, err
		}
	}
	var recentTS []int64
	if mView != nil {
		windowStart := ts.Add(-time.Duration(mView.VelocityWindowSecs) * time.Second)
		vRows, err := tx.Query(ctx, `
			SELECT EXTRACT(EPOCH FROM created_at)::bigint
			FROM payment_attempts
			WHERE agent_id = $1 AND mission_id = $2 AND created_at >= $3
		`, agentID, req.MissionID, windowStart)
		if err != nil {
			return nil, err
		}
		for vRows.Next() {
			var tsec int64
			if err := vRows.Scan(&tsec); err == nil {
				recentTS = append(recentTS, tsec)
			}
		}
		vRows.Close()
	}

	// 6. Invoke Rust deterministic authorization authority (stateless).
	evalInput := worker.AuthoritativeEvalInput{
		AuthenticatedAgentID:    agentID,
		Mission:                 missionSnap,
		Merchant:                merchantSnap,
		Approval:                apprSnap,
		RecentAttemptTimestamps: recentTS,
		AP2LeafAlreadyConsumed:  false,
		Request:                 req,
	}
	if len(agentJWK) > 0 {
		evalInput.AgentAP2PublicJWK = json.RawMessage(agentJWK)
	}
	out, err := evalFn(evalInput)
	if err != nil {
		return nil, err
	}

	// If Rust returned an AP2 leaf hash, verify single-use durability inside PG before committing.
	if out.AP2ClosedLeafHash != nil && *out.AP2ClosedLeafHash != "" && out.Response.Decision == "ALLOW" {
		var exists int
		if qErr := tx.QueryRow(ctx, "SELECT 1 FROM consumed_ap2_mandates WHERE closed_payment_leaf_hash = $1", *out.AP2ClosedLeafHash).Scan(&exists); qErr == nil {
			out.Response.Decision = "BLOCK"
			out.Response.Permit = nil
			out.Response.ReasonCodes = []string{"AP2_MANDATE_ALREADY_CONSUMED"}
			out.ApprovalConsumed = false
		}
	}

	attemptID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}
	fpBytes, err := hex.DecodeString(out.RequestFingerprintHex)
	if err != nil || len(fpBytes) != 32 {
		sum, _ := computeRequestEnvelopeFP(agentID, req)
		fpBytes = sum[:]
	}
	var quoteDigestBytes []byte
	if out.SellerQuoteDigestHex != nil && *out.SellerQuoteDigestHex != "" {
		if b, dErr := hex.DecodeString(*out.SellerQuoteDigestHex); dErr == nil && len(b) == 32 {
			quoteDigestBytes = b
		}
	}

	// 7. Persist atomic state transition.
	attemptState := lifecycle.AttemptBlocked
	if out.Response.Decision == "ASK_USER" {
		attemptState = lifecycle.AttemptAskUser
	} else if out.Response.Decision == "ALLOW" && out.Response.Permit != nil {
		attemptState = lifecycle.AttemptHeld
	}

	if attemptState == lifecycle.AttemptHeld {
		p := out.Response.Permit
		tag, err := tx.Exec(ctx, `
			UPDATE missions
			SET held_paise = held_paise + $1,
			    qty_held = qty_held + $2,
			    updated_at = $3
			WHERE mission_id = $4
			  AND agent_id = $5
			  AND status = 'ACTIVE'
			  AND current_version = $6
			  AND $3 BETWEEN valid_from AND expires_at
			  AND spent_paise + held_paise + $1 <= max_total_paise
			  AND qty_bought + qty_held + $2 <= max_total_qty
		`, int64(p.AuthorizedAmountPaise), int32(out.TxQuantity), ts, p.MissionID, agentID, p.MissionVersion)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			return nil, auth.ErrMissionHoldRejected
		}
	}

	var respJSON []byte
	respJSON, _ = json.Marshal(redactPermitHMACInResponse(out.Response))

	if mView != nil {
		mVer := mView.CurrentVersion
		if out.Response.Permit != nil && out.Response.Permit.MissionVersion > 0 {
			mVer = out.Response.Permit.MissionVersion
		}
		var qty int32 = int32(out.TxQuantity)
		if qty <= 0 {
			qty = 1
		}
		amt := int64(req.PriceBreakdown.FinalPayablePaise)
		if amt <= 0 {
			amt = 1
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO payment_attempts (
				attempt_id, tx_id, agent_id, idempotency_key, request_fingerprint_sha256,
				mission_id, mission_version, merchant_id, payee_id, checkout_hash,
				amount_paise, quantity, currency, decision, state, reason_codes,
				ap2_closed_leaf_hash, seller_quote_id, seller_quote_digest_sha256,
				response_json, created_at, updated_at
			) VALUES (
				$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$21
			)
		`,
			attemptID, req.TxID, agentID, req.IdempotencyKey, fpBytes,
			mView.MissionID, mVer, req.MerchantID, req.PayeeID, req.CheckoutHash,
			amt, qty, req.Currency, out.Response.Decision, attemptState, out.Response.ReasonCodes,
			out.AP2ClosedLeafHash, out.SellerQuoteID, quoteDigestBytes, respJSON, ts,
		)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return nil, errors.New("concurrent duplicate transaction or idempotency key")
			}
			return nil, err
		}
	}

	if attemptState == lifecycle.AttemptHeld && out.Response.Permit != nil {
		p := out.Response.Permit
		if out.AP2ClosedLeafHash != nil && *out.AP2ClosedLeafHash != "" {
			tag, err := tx.Exec(ctx, `
				INSERT INTO consumed_ap2_mandates (closed_payment_leaf_hash, attempt_id, agent_id, consumed_at)
				VALUES ($1,$2,$3,$4)
				ON CONFLICT (closed_payment_leaf_hash) DO NOTHING
			`, *out.AP2ClosedLeafHash, attemptID, agentID, ts)
			if err != nil {
				return nil, err
			}
			if tag.RowsAffected() == 0 {
				// Atomic rollback of hold & attempt on race-condition AP2 replay.
				_ = tx.Rollback(ctx)
				out.Response.Decision = "BLOCK"
				out.Response.Permit = nil
				out.Response.ReasonCodes = []string{"AP2_MANDATE_ALREADY_CONSUMED"}
				return &AuthorizeTxResult{Output: out, AttemptID: attemptID}, nil
			}
		}

		if out.ApprovalConsumed && req.ApprovalToken != nil && *req.ApprovalToken != "" {
			tag, err := tx.Exec(ctx, `
				UPDATE approvals SET consumed_at = $2
				WHERE approval_id = $1 AND mission_version = $3 AND consumed_at IS NULL AND voided_at IS NULL
			`, *req.ApprovalToken, ts, p.MissionVersion)
			if err != nil {
				return nil, err
			}
			if tag.RowsAffected() == 0 {
				_ = tx.Rollback(ctx)
				out.Response.Decision = "BLOCK"
				out.Response.Permit = nil
				out.Response.ReasonCodes = []string{"APPROVAL_REPLAY_DETECTED"}
				return &AuthorizeTxResult{Output: out, AttemptID: attemptID}, nil
			}
		}

		mDigestBytes, _ := hex.DecodeString(p.MissionDigestHex)
		pDigestBytes, _ := hex.DecodeString(ptrStr(out.PermitCanonicalDigestHex))
		pTagBytes, _ := hex.DecodeString(p.HMACTagHex)
		_, err = tx.Exec(ctx, `
			INSERT INTO permits (
				permit_id, attempt_id, tx_id, mission_id, mission_version, mission_digest_sha256,
				agent_id, merchant_id, payee_id, authorized_amount_paise, authorized_quantity,
				currency, checkout_hash, seller_quote_digest_sha256, canonical_digest_sha256,
				hmac_tag, signing_key_id, state, retry_prohibited, issued_at, expires_at, updated_at
			) VALUES (
				$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,'ISSUED',FALSE,$18,$19,$20
			)
		`,
			p.PermitID, attemptID, p.TxID, p.MissionID, p.MissionVersion, mDigestBytes,
			agentID, p.MerchantID, p.PayeeID, int64(p.AuthorizedAmountPaise), int32(out.TxQuantity),
			p.Currency, p.CheckoutHash, quoteDigestBytes, pDigestBytes,
			pTagBytes, p.SigningKeyID, time.Unix(p.IssuedAtUnixTS, 0).UTC(), time.Unix(p.ExpiresAtUnixTS, 0).UTC(), ts,
		)
		if err != nil {
			return nil, err
		}
	}

	var aidPtr, midPtr *string
	if mView != nil {
		aid := attemptID
		aidPtr = &aid
		mid := mView.MissionID
		midPtr = &mid
		pID := permitIDPtr(out.Response.Permit)
		if err := saveEvidenceSnapshotTx(ctx, tx, attemptID, req.TxID, pID, mView.OwnerUserID, mView.MissionID, mView.CurrentVersion, agentID, req.MerchantID, out.EvidenceSnapshot, ts); err != nil {
			return nil, err
		}
		if err := recordInitialAuthorizationEventsTx(ctx, tx, attemptID, mView, req, out, attemptState, ts); err != nil {
			return nil, err
		}
	}
	seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType:   "PAYMENT_AUTHORIZE_" + out.Response.Decision,
		ActorType:   "AGENT",
		ActorID:     &agentID,
		MissionID:   midPtr,
		AttemptID:   aidPtr,
		ReasonCodes: out.Response.ReasonCodes,
		Payload: map[string]any{
			"tx_id":                  req.TxID,
			"merchant_id":            req.MerchantID,
			"amount_paise":           req.PriceBreakdown.FinalPayablePaise,
			"seller_quote_id":        out.SellerQuoteID,
			"ap2_verified":           out.Response.AP2Verified,
			"attempt_state":          attemptState,
			"permit_id":              permitIDPtr(out.Response.Permit),
			"mission_version_locked": versionPtr(mView),
		},
		Now: ts,
	})
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &AuthorizeTxResult{Output: out, AttemptID: attemptID, AuditSeqNo: seq}, nil
}

// ── Two-Step Durable Dispatch & Capture ─────────────────────────────────────────────────

type PreparedDispatch struct {
	Allowed                bool
	AttemptID              string
	TxID                   string
	PermitID               string
	MissionID              string
	MerchantID             string
	PayeeID                string
	AmountPaise            int64
	Currency               string
	ProviderIdempotencyKey string
	BlockedReason          string
	PermitState            string
}

// PrepareDispatchTx atomically revalidates Mission version/digest/status, capability grant,
// permit signature via Rust, marks attempt SENT + permit SENT_TO_PROVIDER + consumed_at,
// and COMMITS BEFORE any external provider call is made.
func (r *PostgresRepository) PrepareDispatchTx(
	ctx context.Context,
	txID, agentID string,
	now time.Time,
	verifyFn func(permit worker.RustPermit, missionStatus string, missionVersion uint64, missionDigestHex string, missionApproved bool, validFrom, validUntil int64) (*worker.PermitVerificationPayload, error),
) (*PreparedDispatch, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()

	var missionID string
	err = tx.QueryRow(ctx, "SELECT mission_id FROM payment_attempts WHERE tx_id = $1", txID).Scan(&missionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &PreparedDispatch{Allowed: false, TxID: txID, BlockedReason: "PERMIT_NOT_FOUND"}, nil
		}
		return nil, err
	}

	// Strict lock order: missions -> payment_attempts -> permits.
	mView, err := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", missionID))
	if err != nil {
		return nil, err
	}

	var (
		attemptID, attAgentID, attState, merchantID, payeeID, currency, checkoutHash string
		attAmount                                                                    int64
		attQty                                                                       int32
		existingIdemKey                                                              *string
	)
	err = tx.QueryRow(ctx, `
		SELECT attempt_id::text, agent_id, state, merchant_id, payee_id, currency, checkout_hash,
		       amount_paise, quantity, provider_idempotency_key
		FROM payment_attempts WHERE tx_id = $1 FOR UPDATE
	`, txID).Scan(&attemptID, &attAgentID, &attState, &merchantID, &payeeID, &currency, &checkoutHash, &attAmount, &attQty, &existingIdemKey)
	if err != nil {
		return nil, err
	}
	if attAgentID != agentID {
		return &PreparedDispatch{Allowed: false, AttemptID: attemptID, TxID: txID, BlockedReason: "AGENT_IDENTITY_SPOOFING"}, nil
	}

	var (
		permitID, pState, pSigKeyID        string
		pMissionVer                        uint64
		pMissionDigest, pQuoteDigest, pTag []byte
		pIssuedAt, pExpiresAt              time.Time
		pRetryProhibited                   bool
		pConsumedAt                        *time.Time
		pAmount                            int64
		pQty                               int32
	)
	err = tx.QueryRow(ctx, `
		SELECT permit_id, state, signing_key_id, mission_version, mission_digest_sha256,
		       seller_quote_digest_sha256, hmac_tag, issued_at, expires_at,
		       retry_prohibited, consumed_at, authorized_amount_paise, authorized_quantity
		FROM permits WHERE attempt_id = $1 FOR UPDATE
	`, attemptID).Scan(
		&permitID, &pState, &pSigKeyID, &pMissionVer, &pMissionDigest,
		&pQuoteDigest, &pTag, &pIssuedAt, &pExpiresAt,
		&pRetryProhibited, &pConsumedAt, &pAmount, &pQty,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &PreparedDispatch{Allowed: false, AttemptID: attemptID, TxID: txID, BlockedReason: "PERMIT_NOT_FOUND"}, nil
		}
		return nil, err
	}

	// Never allow duplicate dispatch or blind retry on UNKNOWN/SENT.
	if pRetryProhibited || pConsumedAt != nil || attState == lifecycle.AttemptSent || attState == lifecycle.AttemptUnknown || attState == lifecycle.AttemptCaptureSent {
		return &PreparedDispatch{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: pState, BlockedReason: "BLIND_RETRY_PROHIBITED_ON_UNKNOWN_STATE"}, nil
	}
	if !lifecycle.CanTransitionAttempt(attState, lifecycle.AttemptSent) || !lifecycle.CanTransitionPermit(pState, lifecycle.PermitSentToProvider) {
		reason := "PAYMENT_ALREADY_DISPATCHED"
		if pState == lifecycle.PermitExpired {
			reason = "PERMIT_EXPIRED"
		} else if pState == lifecycle.PermitAbortedOnRevocation {
			reason = "MISSION_REVOKED_BEFORE_DISPATCH"
		}
		return &PreparedDispatch{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: pState, BlockedReason: reason}, nil
	}

	abortWithHoldRelease := func(newAttState, newPmtState, reason string) (*PreparedDispatch, error) {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = $2, updated_at = $3 WHERE attempt_id = $1", attemptID, newAttState, ts); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = $2, updated_at = $3 WHERE permit_id = $1", permitID, newPmtState, ts); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE missions
			SET held_paise = GREATEST(held_paise - $2, 0),
			    qty_held = GREATEST(qty_held - $3, 0),
			    updated_at = $4
			WHERE mission_id = $1
		`, missionID, pAmount, pQty, ts); err != nil {
			return nil, err
		}
		pid := permitID
		evType := "DISPATCH_ABORTED"
		if newPmtState == lifecycle.PermitExpired {
			evType = "PERMIT_EXPIRED"
		}
		if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, &pid,
			"dispatch_abort:"+permitID+":"+reason, evType, "GO_GATEWAY",
			ts, ts, map[string]any{
				"permit_id":     permitID,
				"permit_state":  newPmtState,
				"attempt_state": newAttState,
				"reason_code":   reason,
			}); err != nil {
			return nil, err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_DISPATCH_ABORTED",
			ActorType:   "AGENT",
			ActorID:     &agentID,
			MissionID:   &missionID,
			AttemptID:   &attemptID,
			ReasonCodes: []string{reason},
			Payload:     map[string]any{"tx_id": txID, "permit_id": permitID, "permit_state": newPmtState},
			Now:         ts,
		}); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &PreparedDispatch{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: newPmtState, BlockedReason: reason}, nil
	}

	// Re-check capability grant inside dispatch transaction (catches revocation between authorize and dispatch).
	if capErr := checkCapabilityTx(ctx, tx, agentID, missionID, auth.CapabilityPaymentsCreate, ts); capErr != nil {
		return abortWithHoldRelease(lifecycle.AttemptAborted, lifecycle.PermitAbortedOnRevocation, capErr.Code)
	}

	var quoteHexPtr *string
	if len(pQuoteDigest) == 32 {
		s := hex.EncodeToString(pQuoteDigest)
		quoteHexPtr = &s
	}
	rustPermit := worker.RustPermit{
		PermitID:              permitID,
		TxID:                  txID,
		MissionID:             missionID,
		MissionVersion:        pMissionVer,
		MissionDigestHex:      hex.EncodeToString(pMissionDigest),
		AgentID:               agentID,
		MerchantID:            merchantID,
		PayeeID:               payeeID,
		AuthorizedAmountPaise: uint64(pAmount),
		Currency:              currency,
		CheckoutHash:          checkoutHash,
		SellerQuoteDigestHex:  quoteHexPtr,
		IssuedAtUnixTS:        pIssuedAt.UTC().Unix(),
		ExpiresAtUnixTS:       pExpiresAt.UTC().Unix(),
		SigningKeyID:          pSigKeyID,
		HMACTagHex:            hex.EncodeToString(pTag),
	}

	// Revalidate exact permit HMAC, expiry, and Mission version/digest/status in Rust.
	pv, err := verifyFn(rustPermit, mView.Status, mView.CurrentVersion, mView.CurrentDigestHex, mView.Approved, mView.ValidFrom.UTC().Unix(), mView.ExpiresAt.UTC().Unix())
	if err != nil {
		return nil, err
	}
	if !pv.Valid {
		reason := "PERMIT_INVALID_SIGNATURE"
		if pv.ReasonCode != nil {
			reason = *pv.ReasonCode
		}
		newAtt, newPmt := lifecycle.AttemptAborted, lifecycle.PermitAbortedOnRevocation
		if reason == "PERMIT_EXPIRED" {
			newAtt, newPmt = lifecycle.AttemptExpired, lifecycle.PermitExpired
		}
		return abortWithHoldRelease(newAtt, newPmt, reason)
	}

	// Durable SENT transition BEFORE calling external provider!
	provIdemKey := "pg_disp_" + attemptID
	if existingIdemKey != nil && *existingIdemKey != "" {
		provIdemKey = *existingIdemKey
	}
	if _, err := tx.Exec(ctx, `
		UPDATE payment_attempts
		SET state = 'SENT', provider_idempotency_key = $2, updated_at = $3
		WHERE attempt_id = $1 AND state = 'HELD'
	`, attemptID, provIdemKey, ts); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE permits
		SET state = 'SENT_TO_PROVIDER', retry_prohibited = TRUE, consumed_at = $2, updated_at = $2
		WHERE permit_id = $1 AND state = 'ISSUED' AND consumed_at IS NULL
	`, permitID, ts); err != nil {
		return nil, err
	}
	pidSent := permitID
	if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, &pidSent,
		"sent_to_provider:"+permitID, "SENT_TO_PROVIDER", "GO_GATEWAY",
		ts, ts, map[string]any{
			"permit_id":                permitID,
			"permit_state":             lifecycle.PermitSentToProvider,
			"attempt_state":            lifecycle.AttemptSent,
			"provider_idempotency_key": provIdemKey,
			"amount_minor":             pAmount,
		}); err != nil {
		return nil, err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "PAYMENT_DISPATCH_SENT",
		ActorType: "AGENT",
		ActorID:   &agentID,
		MissionID: &missionID,
		AttemptID: &attemptID,
		Payload:   map[string]any{"tx_id": txID, "permit_id": permitID, "provider_idempotency_key": provIdemKey, "amount_paise": pAmount},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &PreparedDispatch{
		Allowed:                true,
		AttemptID:              attemptID,
		TxID:                   txID,
		PermitID:               permitID,
		MissionID:              missionID,
		MerchantID:             merchantID,
		PayeeID:                payeeID,
		AmountPaise:            pAmount,
		Currency:               currency,
		ProviderIdempotencyKey: provIdemKey,
		PermitState:            lifecycle.PermitSentToProvider,
	}, nil
}

func (r *PostgresRepository) RecordDispatchOutcomeTx(ctx context.Context, prep *PreparedDispatch, res provider.AuthorizeResult, callErr error, now time.Time) (outcome, settlementStatus, permitState string, retryProhibited bool, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", "", "", false, err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()

	// Lock mission first for consistent lock order.
	var curHeld int64
	if err := tx.QueryRow(ctx, "SELECT held_paise FROM missions WHERE mission_id = $1 FOR UPDATE", prep.MissionID).Scan(&curHeld); err != nil {
		return "", "", "", false, err
	}
	var attState string
	if err := tx.QueryRow(ctx, "SELECT state FROM payment_attempts WHERE attempt_id = $1 FOR UPDATE", prep.AttemptID).Scan(&attState); err != nil {
		return "", "", "", false, err
	}
	if attState != lifecycle.AttemptSent {
		return "ALREADY_RESOLVED", attState, "", true, tx.Commit(ctx)
	}

	if callErr != nil {
		// Timeout or unknown outcome -> UNKNOWN, RETAIN hold, PROHIBIT blind retry.
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'UNKNOWN', updated_at = $2 WHERE attempt_id = $1", prep.AttemptID, ts); err != nil {
			return "", "", "", false, err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'UNKNOWN_IN_DOUBT', retry_prohibited = TRUE, updated_at = $2 WHERE permit_id = $1", prep.PermitID, ts); err != nil {
			return "", "", "", false, err
		}
		pidUnk := prep.PermitID
		if err := appendEvidenceEventTx(ctx, tx, prep.AttemptID, prep.TxID, &pidUnk,
			"provider_unknown:"+prep.PermitID, "PROVIDER_UNKNOWN", "PROVIDER",
			ts, ts, map[string]any{
				"permit_id":     prep.PermitID,
				"permit_state":  lifecycle.PermitUnknownInDoubt,
				"attempt_state": lifecycle.AttemptUnknown,
				"reason_code":   "PROVIDER_TIMEOUT_UNKNOWN_STATE",
			}); err != nil {
			return "", "", "", false, err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_DISPATCH_UNKNOWN",
			ActorType:   "SYSTEM",
			MissionID:   &prep.MissionID,
			AttemptID:   &prep.AttemptID,
			ReasonCodes: []string{"PROVIDER_TIMEOUT_UNKNOWN_STATE"},
			Payload:     map[string]any{"tx_id": prep.TxID, "permit_id": prep.PermitID, "error": callErr.Error()},
			Now:         ts,
		}); err != nil {
			return "", "", "", false, err
		}
		return "UNKNOWN", "UNKNOWN_IN_DOUBT", lifecycle.PermitUnknownInDoubt, true, tx.Commit(ctx)
	}

	if res.Approved {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'PROVIDER_AUTHORIZED', provider_ref = $2, updated_at = $3 WHERE attempt_id = $1", prep.AttemptID, res.ProviderRef, ts); err != nil {
			return "", "", "", false, err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'AUTHORIZED_AT_PROVIDER', provider_ref = $2, retry_prohibited = FALSE, updated_at = $3 WHERE permit_id = $1", prep.PermitID, res.ProviderRef, ts); err != nil {
			return "", "", "", false, err
		}
		pidAuth := prep.PermitID
		if err := appendEvidenceEventTx(ctx, tx, prep.AttemptID, prep.TxID, &pidAuth,
			"provider_authorized:"+prep.PermitID, "AUTHORIZED_AT_PROVIDER", "PROVIDER",
			ts, ts, map[string]any{
				"permit_id":     prep.PermitID,
				"permit_state":  lifecycle.PermitAuthorizedAtProvider,
				"attempt_state": lifecycle.AttemptProviderAuthorized,
				"provider_ref":  res.ProviderRef,
			}); err != nil {
			return "", "", "", false, err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType: "PAYMENT_PROVIDER_AUTHORIZED",
			ActorType: "SYSTEM",
			MissionID: &prep.MissionID,
			AttemptID: &prep.AttemptID,
			Payload:   map[string]any{"tx_id": prep.TxID, "permit_id": prep.PermitID, "provider_ref": res.ProviderRef},
			Now:       ts,
		}); err != nil {
			return "", "", "", false, err
		}
		return "PROVIDER_AUTHORIZED", "AUTHORIZED_AT_PROVIDER_NOT_CAPTURED", lifecycle.PermitAuthorizedAtProvider, false, tx.Commit(ctx)
	}

	// Definite provider decline -> FAILED, release hold.
	if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'FAILED', provider_code = $2, updated_at = $3 WHERE attempt_id = $1", prep.AttemptID, res.Code, ts); err != nil {
		return "", "", "", false, err
	}
	if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'PROVIDER_DECLINED', retry_prohibited = FALSE, updated_at = $2 WHERE permit_id = $1", prep.PermitID, ts); err != nil {
		return "", "", "", false, err
	}
	var qty int32
	_ = tx.QueryRow(ctx, "SELECT quantity FROM payment_attempts WHERE attempt_id = $1", prep.AttemptID).Scan(&qty)
	if _, err := tx.Exec(ctx, `
		UPDATE missions
		SET held_paise = GREATEST(held_paise - $2, 0),
		    qty_held = GREATEST(qty_held - $3, 0),
		    updated_at = $4
		WHERE mission_id = $1
	`, prep.MissionID, prep.AmountPaise, qty, ts); err != nil {
		return "", "", "", false, err
	}
	pidDec := prep.PermitID
	if err := appendEvidenceEventTx(ctx, tx, prep.AttemptID, prep.TxID, &pidDec,
		"provider_declined:"+prep.PermitID, "PROVIDER_DECLINED", "PROVIDER",
		ts, ts, map[string]any{
			"permit_id":     prep.PermitID,
			"permit_state":  lifecycle.PermitProviderDeclined,
			"attempt_state": lifecycle.AttemptFailed,
			"provider_code": res.Code,
		}); err != nil {
		return "", "", "", false, err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType:   "PAYMENT_PROVIDER_DECLINED",
		ActorType:   "SYSTEM",
		MissionID:   &prep.MissionID,
		AttemptID:   &prep.AttemptID,
		ReasonCodes: []string{"PROVIDER_DECLINED_INSUFFICIENT_FUNDS"},
		Payload:     map[string]any{"tx_id": prep.TxID, "permit_id": prep.PermitID, "provider_code": res.Code},
		Now:         ts,
	}); err != nil {
		return "", "", "", false, err
	}
	return "PROVIDER_FAILURE", "DECLINED", lifecycle.PermitProviderDeclined, false, tx.Commit(ctx)
}

type PreparedCapture struct {
	Allowed               bool
	AttemptID             string
	TxID                  string
	PermitID              string
	MissionID             string
	ProviderRef           string
	AmountPaise           int64
	Quantity              int32
	Currency              string
	CaptureIdempotencyKey string
	BlockedReason         string
	PermitState           string
}

func (r *PostgresRepository) PrepareCaptureTx(
	ctx context.Context,
	txID, agentID string,
	now time.Time,
	verifyFn func(permit worker.RustPermit, missionStatus string, missionVersion uint64, missionDigestHex string, missionApproved bool, validFrom, validUntil int64) (*worker.PermitVerificationPayload, error),
) (*PreparedCapture, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()

	var missionID string
	err = tx.QueryRow(ctx, "SELECT mission_id FROM payment_attempts WHERE tx_id = $1", txID).Scan(&missionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &PreparedCapture{Allowed: false, TxID: txID, BlockedReason: "CAPTURE_WITHOUT_AUTHORIZATION"}, nil
		}
		return nil, err
	}
	mView, err := scanMissionView(tx.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1 FOR UPDATE OF m", missionID))
	if err != nil {
		return nil, err
	}

	var attemptID, attAgentID, attState, currency, merchantID, payeeID, checkoutHash string
	var providerRef *string
	var amount int64
	var qty int32
	err = tx.QueryRow(ctx, `
		SELECT attempt_id::text, agent_id, state, provider_ref, amount_paise, quantity, currency,
		       merchant_id, payee_id, checkout_hash
		FROM payment_attempts WHERE tx_id = $1 FOR UPDATE
	`, txID).Scan(&attemptID, &attAgentID, &attState, &providerRef, &amount, &qty, &currency, &merchantID, &payeeID, &checkoutHash)
	if err != nil {
		return nil, err
	}
	if attAgentID != agentID {
		return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, BlockedReason: "AGENT_IDENTITY_SPOOFING"}, nil
	}

	var (
		permitID, pState, pSigKeyID        string
		pMissionVer                        uint64
		pMissionDigest, pQuoteDigest, pTag []byte
		pIssuedAt, pExpiresAt              time.Time
		pAmount                            int64
	)
	err = tx.QueryRow(ctx, `
		SELECT permit_id, state, signing_key_id, mission_version, mission_digest_sha256,
		       seller_quote_digest_sha256, hmac_tag, issued_at, expires_at, authorized_amount_paise
		FROM permits WHERE attempt_id = $1 FOR UPDATE
	`, attemptID).Scan(
		&permitID, &pState, &pSigKeyID, &pMissionVer, &pMissionDigest,
		&pQuoteDigest, &pTag, &pIssuedAt, &pExpiresAt, &pAmount,
	)
	if err != nil {
		return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, BlockedReason: "CAPTURE_WITHOUT_AUTHORIZATION"}, nil
	}
	if pState == lifecycle.PermitCaptured || attState == lifecycle.AttemptSucceeded {
		return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: pState, BlockedReason: "PERMIT_ALREADY_CAPTURED"}, nil
	}
	if !lifecycle.CanTransitionAttempt(attState, lifecycle.AttemptCaptureSent) || !lifecycle.CanTransitionPermit(pState, lifecycle.PermitCapturePending) {
		return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: pState, BlockedReason: "CAPTURE_WITHOUT_AUTHORIZATION"}, nil
	}

	// Re-check capability grant prior to capture.
	if capErr := checkCapabilityTx(ctx, tx, agentID, missionID, auth.CapabilityPaymentsCreate, ts); capErr != nil {
		return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: pState, BlockedReason: capErr.Code}, nil
	}

	if !ts.Before(pExpiresAt) {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'EXPIRED', updated_at = $2 WHERE attempt_id = $1", attemptID, ts); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'EXPIRED', updated_at = $2 WHERE permit_id = $1", permitID, ts); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, "UPDATE missions SET held_paise = GREATEST(held_paise - $2, 0), qty_held = GREATEST(qty_held - $3, 0), updated_at = $4 WHERE mission_id = $1", missionID, amount, qty, ts); err != nil {
			return nil, err
		}
		pidExp := permitID
		if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, &pidExp,
			"permit_expired_capture:"+permitID, "PERMIT_EXPIRED", "GO_GATEWAY",
			ts, ts, map[string]any{
				"permit_id":     permitID,
				"permit_state":  lifecycle.PermitExpired,
				"attempt_state": lifecycle.AttemptExpired,
			}); err != nil {
			return nil, err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_CAPTURE_EXPIRED",
			ActorType:   "SYSTEM",
			MissionID:   &missionID,
			AttemptID:   &attemptID,
			ReasonCodes: []string{"PERMIT_EXPIRED"},
			Payload:     map[string]any{"tx_id": txID, "permit_id": permitID},
			Now:         ts,
		}); err != nil {
			return nil, err
		}
		return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: lifecycle.PermitExpired, BlockedReason: "PERMIT_EXPIRED"}, tx.Commit(ctx)
	}

	// Verify permit HMAC, expiry, and exact Mission version/digest bindings in Rust before capture.
	if verifyFn != nil {
		var quoteHexPtr *string
		if len(pQuoteDigest) == 32 {
			s := hex.EncodeToString(pQuoteDigest)
			quoteHexPtr = &s
		}
		rustPermit := worker.RustPermit{
			PermitID:              permitID,
			TxID:                  txID,
			MissionID:             missionID,
			MissionVersion:        pMissionVer,
			MissionDigestHex:      hex.EncodeToString(pMissionDigest),
			AgentID:               agentID,
			MerchantID:            merchantID,
			PayeeID:               payeeID,
			AuthorizedAmountPaise: uint64(pAmount),
			Currency:              currency,
			CheckoutHash:          checkoutHash,
			SellerQuoteDigestHex:  quoteHexPtr,
			IssuedAtUnixTS:        pIssuedAt.UTC().Unix(),
			ExpiresAtUnixTS:       pExpiresAt.UTC().Unix(),
			SigningKeyID:          pSigKeyID,
			HMACTagHex:            hex.EncodeToString(pTag),
		}
		pv, err := verifyFn(rustPermit, mView.Status, mView.CurrentVersion, mView.CurrentDigestHex, mView.Approved, mView.ValidFrom.UTC().Unix(), mView.ExpiresAt.UTC().Unix())
		if err != nil {
			return nil, err
		}
		if !pv.Valid {
			reason := "PERMIT_INVALID_SIGNATURE"
			if pv.ReasonCode != nil {
				reason = *pv.ReasonCode
			}
			return &PreparedCapture{Allowed: false, AttemptID: attemptID, TxID: txID, PermitID: permitID, PermitState: pState, BlockedReason: reason}, nil
		}
	}

	capIdemKey := "pg_cap_" + attemptID
	if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'CAPTURE_SENT', capture_idempotency_key = $2, updated_at = $3 WHERE attempt_id = $1", attemptID, capIdemKey, ts); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'CAPTURE_PENDING', retry_prohibited = TRUE, updated_at = $2 WHERE permit_id = $1", permitID, ts); err != nil {
		return nil, err
	}
	pidCapSent := permitID
	if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, &pidCapSent,
		"capture_sent:"+permitID, "CAPTURE_SENT", "GO_GATEWAY",
		ts, ts, map[string]any{
			"permit_id":               permitID,
			"permit_state":            lifecycle.PermitCapturePending,
			"attempt_state":           lifecycle.AttemptCaptureSent,
			"capture_idempotency_key": capIdemKey,
		}); err != nil {
		return nil, err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "PAYMENT_CAPTURE_SENT",
		ActorType: "AGENT",
		ActorID:   &agentID,
		MissionID: &missionID,
		AttemptID: &attemptID,
		Payload:   map[string]any{"tx_id": txID, "permit_id": permitID, "capture_idempotency_key": capIdemKey},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	pRef := ""
	if providerRef != nil {
		pRef = *providerRef
	}
	return &PreparedCapture{
		Allowed: true, AttemptID: attemptID, TxID: txID, PermitID: permitID,
		MissionID: missionID, ProviderRef: pRef, AmountPaise: amount, Quantity: qty,
		Currency: currency, CaptureIdempotencyKey: capIdemKey, PermitState: lifecycle.PermitCapturePending,
	}, nil
}

func convertHoldToSpentAndMaybeExhaustTx(ctx context.Context, tx pgx.Tx, missionID string, amount int64, qty int32, now time.Time) (bool, error) {
	var spent, held, maxTotal int64
	var qBought, qHeld, maxQty int32
	var status string
	err := tx.QueryRow(ctx, `
		UPDATE missions
		SET held_paise = GREATEST(held_paise - $2, 0),
		    spent_paise = spent_paise + $2,
		    qty_held = GREATEST(qty_held - $3, 0),
		    qty_bought = qty_bought + $3,
		    updated_at = $4
		WHERE mission_id = $1
		RETURNING spent_paise, held_paise, max_total_paise, qty_bought, qty_held, max_total_qty, status
	`, missionID, amount, qty, now.UTC()).Scan(&spent, &held, &maxTotal, &qBought, &qHeld, &maxQty, &status)
	if err != nil {
		return false, err
	}
	if status == lifecycle.MissionActive && held == 0 && qHeld == 0 && (spent >= maxTotal || qBought >= maxQty) {
		if _, err := tx.Exec(ctx, "UPDATE missions SET status = 'USED_UP', updated_at = $2 WHERE mission_id = $1", missionID, now.UTC()); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

func (r *PostgresRepository) RecordCaptureOutcomeTx(ctx context.Context, prep *PreparedCapture, res provider.CaptureResult, callErr error, now time.Time) (outcome, settlementStatus, permitState string, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", "", "", err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()

	if _, err := tx.Exec(ctx, "SELECT 1 FROM missions WHERE mission_id = $1 FOR UPDATE", prep.MissionID); err != nil {
		return "", "", "", err
	}
	var attState string
	if err := tx.QueryRow(ctx, "SELECT state FROM payment_attempts WHERE attempt_id = $1 FOR UPDATE", prep.AttemptID).Scan(&attState); err != nil {
		return "", "", "", err
	}
	if attState != lifecycle.AttemptCaptureSent {
		return "ALREADY_RESOLVED", attState, "", tx.Commit(ctx)
	}

	if callErr != nil {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'UNKNOWN', updated_at = $2 WHERE attempt_id = $1", prep.AttemptID, ts); err != nil {
			return "", "", "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'UNKNOWN_IN_DOUBT', retry_prohibited = TRUE, updated_at = $2 WHERE permit_id = $1", prep.PermitID, ts); err != nil {
			return "", "", "", err
		}
		pidCapUnk := prep.PermitID
		if err := appendEvidenceEventTx(ctx, tx, prep.AttemptID, prep.TxID, &pidCapUnk,
			"capture_unknown:"+prep.PermitID, "CAPTURE_UNKNOWN", "PROVIDER",
			ts, ts, map[string]any{
				"permit_id":     prep.PermitID,
				"permit_state":  lifecycle.PermitUnknownInDoubt,
				"attempt_state": lifecycle.AttemptUnknown,
			}); err != nil {
			return "", "", "", err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_CAPTURE_UNKNOWN",
			ActorType:   "SYSTEM",
			MissionID:   &prep.MissionID,
			AttemptID:   &prep.AttemptID,
			ReasonCodes: []string{"PROVIDER_TIMEOUT_UNKNOWN_STATE"},
			Payload:     map[string]any{"tx_id": prep.TxID, "permit_id": prep.PermitID, "error": callErr.Error()},
			Now:         ts,
		}); err != nil {
			return "", "", "", err
		}
		return "UNKNOWN", "UNKNOWN_IN_DOUBT", lifecycle.PermitUnknownInDoubt, tx.Commit(ctx)
	}

	if res.Captured {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'SUCCEEDED', capture_ref = $2, updated_at = $3 WHERE attempt_id = $1", prep.AttemptID, res.CaptureRef, ts); err != nil {
			return "", "", "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'CAPTURED', capture_ref = $2, retry_prohibited = TRUE, updated_at = $3 WHERE permit_id = $1", prep.PermitID, res.CaptureRef, ts); err != nil {
			return "", "", "", err
		}
		exhausted, err := convertHoldToSpentAndMaybeExhaustTx(ctx, tx, prep.MissionID, prep.AmountPaise, prep.Quantity, ts)
		if err != nil {
			return "", "", "", err
		}
		pidCap := prep.PermitID
		if err := appendEvidenceEventTx(ctx, tx, prep.AttemptID, prep.TxID, &pidCap,
			"captured:"+prep.PermitID, "CAPTURED", "PROVIDER",
			ts, ts, map[string]any{
				"permit_id":       prep.PermitID,
				"permit_state":    lifecycle.PermitCaptured,
				"attempt_state":   lifecycle.AttemptSucceeded,
				"capture_ref":     res.CaptureRef,
				"amount_minor":    prep.AmountPaise,
				"mission_used_up": exhausted,
			}); err != nil {
			return "", "", "", err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType: "PAYMENT_CAPTURED",
			ActorType: "SYSTEM",
			MissionID: &prep.MissionID,
			AttemptID: &prep.AttemptID,
			Payload:   map[string]any{"tx_id": prep.TxID, "permit_id": prep.PermitID, "capture_ref": res.CaptureRef, "mission_used_up": exhausted},
			Now:       ts,
		}); err != nil {
			return "", "", "", err
		}
		return "CAPTURED", "CAPTURED", lifecycle.PermitCaptured, tx.Commit(ctx)
	}

	if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'FAILED', provider_code = $2, updated_at = $3 WHERE attempt_id = $1", prep.AttemptID, res.Code, ts); err != nil {
		return "", "", "", err
	}
	if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'PROVIDER_DECLINED', retry_prohibited = FALSE, updated_at = $2 WHERE permit_id = $1", prep.PermitID, ts); err != nil {
		return "", "", "", err
	}
	if _, err := tx.Exec(ctx, "UPDATE missions SET held_paise = GREATEST(held_paise - $2, 0), qty_held = GREATEST(qty_held - $3, 0), updated_at = $4 WHERE mission_id = $1", prep.MissionID, prep.AmountPaise, prep.Quantity, ts); err != nil {
		return "", "", "", err
	}
	pidCapDec := prep.PermitID
	if err := appendEvidenceEventTx(ctx, tx, prep.AttemptID, prep.TxID, &pidCapDec,
		"capture_declined:"+prep.PermitID, "CAPTURE_DECLINED", "PROVIDER",
		ts, ts, map[string]any{
			"permit_id":     prep.PermitID,
			"permit_state":  lifecycle.PermitProviderDeclined,
			"attempt_state": lifecycle.AttemptFailed,
			"provider_code": res.Code,
		}); err != nil {
		return "", "", "", err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType:   "PAYMENT_CAPTURE_DECLINED",
		ActorType:   "SYSTEM",
		MissionID:   &prep.MissionID,
		AttemptID:   &prep.AttemptID,
		ReasonCodes: []string{"PROVIDER_DECLINED_INSUFFICIENT_FUNDS"},
		Payload:     map[string]any{"tx_id": prep.TxID, "permit_id": prep.PermitID, "provider_code": res.Code},
		Now:         ts,
	}); err != nil {
		return "", "", "", err
	}
	return "PROVIDER_FAILURE", "DECLINED", lifecycle.PermitProviderDeclined, tx.Commit(ctx)
}

// ── Payment Attempt Inspection ──────────────────────────────────────────────────────────

// AP2ArtifactRefView carries strictly non-secret artifact metadata and SHA-256 digests.
// Verbatim signed tokens and disclosures remain exclusively in VPEB evidence bundles.
type AP2ArtifactRefView struct {
	Role               string `json:"role"`
	MediaType          string `json:"media_type"`
	Serialization      string `json:"serialization"`
	SHA256Hex          string `json:"sha256_hex"`
	SHA256B64URL       string `json:"sha256_b64url"`
	VerificationResult string `json:"verification_result"`
}

// PaymentLifecycleEventView exposes ordered, whitelisted non-secret lifecycle events.
type PaymentLifecycleEventView struct {
	SequenceNumber int64          `json:"sequence_number"`
	EventType      string         `json:"event_type"`
	OccurredAt     string         `json:"occurred_at"`
	EventSource    string         `json:"event_source"`
	Details        map[string]any `json:"details,omitempty"`
}

type PaymentAttemptView struct {
	AttemptID                  string                      `json:"attempt_id"`
	TxID                       string                      `json:"tx_id"`
	AgentID                    string                      `json:"agent_id"`
	AgentName                  string                      `json:"agent_name,omitempty"`
	MissionID                  string                      `json:"mission_id"`
	MissionPurpose             string                      `json:"mission_purpose,omitempty"`
	MissionOwnerUserID         string                      `json:"mission_owner_user_id"`
	MissionVersion             uint64                      `json:"mission_version"`
	MerchantID                 string                      `json:"merchant_id"`
	MerchantName               string                      `json:"merchant_name,omitempty"`
	MerchantDomain             string                      `json:"merchant_domain,omitempty"`
	MerchantVerificationStatus string                      `json:"merchant_verification_status,omitempty"`
	PayeeID                    string                      `json:"payee_id"`
	CheckoutHash               string                      `json:"checkout_hash"`
	QuotedAmountPaise          *int64                      `json:"quoted_amount_paise,omitempty"`
	AmountPaise                int64                       `json:"amount_paise"`
	Quantity                   int32                       `json:"quantity"`
	Currency                   string                      `json:"currency"`
	Decision                   string                      `json:"decision"`
	State                      string                      `json:"state"`
	ReasonCodes                []string                    `json:"reason_codes"`
	AP2Verified                *bool                       `json:"ap2_verified,omitempty"`
	AP2FlowMode                *string                     `json:"ap2_flow_mode,omitempty"`
	AP2VerificationStatus      *string                     `json:"ap2_verification_status,omitempty"`
	AP2VerificationErrors      []string                    `json:"ap2_verification_errors,omitempty"`
	AP2TransactionID           *string                     `json:"ap2_transaction_id,omitempty"`
	AP2ClosedLeafHash          *string                     `json:"ap2_closed_leaf_hash,omitempty"`
	AP2ContextID               *string                     `json:"ap2_context_id,omitempty"`
	AP2TaskID                  *string                     `json:"ap2_task_id,omitempty"`
	PaymentCredentialRef       *string                     `json:"payment_credential_ref,omitempty"`
	AP2ReceiptRef              *string                     `json:"ap2_receipt_ref,omitempty"`
	AP2ReceiptStatus           *string                     `json:"ap2_receipt_status,omitempty"`
	AP2ReceiptFormat           *string                     `json:"ap2_receipt_format,omitempty"`
	AP2ReceiptSHA256           *string                     `json:"ap2_receipt_sha256,omitempty"`
	AP2Artifacts               []AP2ArtifactRefView        `json:"ap2_artifacts,omitempty"`
	CapabilityGrantID          *string                     `json:"capability_grant_id,omitempty"`
	PermitID                   *string                     `json:"permit_id,omitempty"`
	PermitState                *string                     `json:"permit_state,omitempty"`
	ProviderRef                *string                     `json:"provider_ref,omitempty"`
	CaptureRef                 *string                     `json:"capture_ref,omitempty"`
	ProviderCode               *string                     `json:"provider_code,omitempty"`
	SettlementStatus           string                      `json:"settlement_status,omitempty"`
	ProviderIdempotencyKey     *string                     `json:"provider_idempotency_key,omitempty"`
	CaptureIdempotencyKey      *string                     `json:"capture_idempotency_key,omitempty"`
	LifecycleEvents            []PaymentLifecycleEventView `json:"lifecycle_events,omitempty"`
	CreatedAt                  time.Time                   `json:"created_at"`
	UpdatedAt                  time.Time                   `json:"updated_at"`
}

const selectPaymentAttemptViewSQL = `
	SELECT a.attempt_id::text, a.tx_id, a.agent_id, COALESCE(ag.display_name, a.agent_id),
	       a.mission_id, COALESCE(m.purpose, a.mission_id), m.owner_user_id::text,
	       a.mission_version, a.merchant_id, COALESCE(mc.display_name, a.merchant_id),
	       COALESCE(mc.canonical_domain, ''), COALESCE(mc.verification_status, ''),
	       a.payee_id, a.checkout_hash, a.amount_paise, a.quantity,
	       a.currency, a.decision, a.state, a.reason_codes,
	       p.permit_id, p.state, a.provider_ref, a.capture_ref, a.provider_code,
	       a.provider_idempotency_key, a.capture_idempotency_key,
	       a.ap2_closed_leaf_hash, cg.grant_id::text, s.snapshot_json,
	       a.response_json, a.created_at, a.updated_at
	FROM payment_attempts a
	JOIN missions m ON m.mission_id = a.mission_id
	LEFT JOIN permits p ON p.attempt_id = a.attempt_id
	LEFT JOIN merchants mc ON mc.merchant_id = a.merchant_id
	LEFT JOIN agents ag ON ag.agent_id = a.agent_id
	LEFT JOIN payment_evidence_snapshots s ON s.attempt_id = a.attempt_id
	LEFT JOIN LATERAL (
		SELECT grant_id
		FROM capability_grants
		WHERE agent_id = a.agent_id AND mission_id = a.mission_id
		ORDER BY issued_at DESC
		LIMIT 1
	) cg ON TRUE
`

func deriveAttemptSettlementStatus(state string, permitState *string) string {
	ps := ""
	if permitState != nil {
		ps = strings.ToUpper(*permitState)
	}
	switch strings.ToUpper(state) {
	case lifecycle.AttemptSucceeded:
		return "CAPTURED"
	case lifecycle.AttemptProviderAuthorized:
		return "AUTHORIZED_AT_PROVIDER_NOT_CAPTURED"
	case lifecycle.AttemptFailed:
		if ps == lifecycle.PermitProviderDeclined {
			return "DECLINED"
		}
		return "NOT_SETTLED"
	case lifecycle.AttemptUnknown:
		return "UNKNOWN_IN_DOUBT"
	default:
		return "NOT_SETTLED"
	}
}

func scanPaymentAttemptView(row pgx.Row) (*PaymentAttemptView, error) {
	var v PaymentAttemptView
	var snapRaw []byte
	var respRaw []byte
	err := row.Scan(
		&v.AttemptID, &v.TxID, &v.AgentID, &v.AgentName,
		&v.MissionID, &v.MissionPurpose, &v.MissionOwnerUserID,
		&v.MissionVersion, &v.MerchantID, &v.MerchantName,
		&v.MerchantDomain, &v.MerchantVerificationStatus,
		&v.PayeeID, &v.CheckoutHash, &v.AmountPaise, &v.Quantity,
		&v.Currency, &v.Decision, &v.State, &v.ReasonCodes,
		&v.PermitID, &v.PermitState, &v.ProviderRef, &v.CaptureRef, &v.ProviderCode,
		&v.ProviderIdempotencyKey, &v.CaptureIdempotencyKey,
		&v.AP2ClosedLeafHash, &v.CapabilityGrantID, &snapRaw,
		&respRaw, &v.CreatedAt, &v.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if v.ReasonCodes == nil {
		v.ReasonCodes = []string{}
	}
	v.SettlementStatus = deriveAttemptSettlementStatus(v.State, v.PermitState)
	if len(respRaw) > 0 {
		var meta struct {
			ExpectedAmountPaise *int64 `json:"expected_amount_paise"`
			AP2Verified         *bool  `json:"ap2_verified"`
		}
		if json.Unmarshal(respRaw, &meta) == nil {
			v.QuotedAmountPaise = meta.ExpectedAmountPaise
			v.AP2Verified = meta.AP2Verified
		}
	}
	if len(snapRaw) > 0 {
		var snap struct {
			AP2Evidence struct {
				Present                bool     `json:"present"`
				FlowMode               *string  `json:"flow_mode"`
				VerificationStatus     string   `json:"verification_status"`
				VerificationErrorCodes []string `json:"verification_error_codes"`
				Bindings               *struct {
					PaymentTransactionID  *string `json:"payment_transaction_id"`
					ClosedPaymentLeafHash *string `json:"closed_payment_leaf_hash"`
				} `json:"bindings"`
				Artifacts []AP2ArtifactRefView `json:"artifacts"`
			} `json:"ap2_evidence"`
		}
		if json.Unmarshal(snapRaw, &snap) == nil && snap.AP2Evidence.Present {
			if snap.AP2Evidence.FlowMode != nil && *snap.AP2Evidence.FlowMode != "" {
				fm := *snap.AP2Evidence.FlowMode
				v.AP2FlowMode = &fm
			}
			if snap.AP2Evidence.VerificationStatus != "" {
				vs := snap.AP2Evidence.VerificationStatus
				v.AP2VerificationStatus = &vs
			}
			if len(snap.AP2Evidence.VerificationErrorCodes) > 0 {
				v.AP2VerificationErrors = snap.AP2Evidence.VerificationErrorCodes
			}
			if snap.AP2Evidence.Bindings != nil {
				if snap.AP2Evidence.Bindings.PaymentTransactionID != nil && *snap.AP2Evidence.Bindings.PaymentTransactionID != "" {
					tid := *snap.AP2Evidence.Bindings.PaymentTransactionID
					v.AP2TransactionID = &tid
				}
				if (v.AP2ClosedLeafHash == nil || *v.AP2ClosedLeafHash == "") &&
					snap.AP2Evidence.Bindings.ClosedPaymentLeafHash != nil && *snap.AP2Evidence.Bindings.ClosedPaymentLeafHash != "" {
					lh := *snap.AP2Evidence.Bindings.ClosedPaymentLeafHash
					v.AP2ClosedLeafHash = &lh
				}
			}
			if len(snap.AP2Evidence.Artifacts) > 0 {
				v.AP2Artifacts = snap.AP2Evidence.Artifacts
			}
		}
	}
	return &v, nil
}

var allowedActivityEventKeys = map[string]struct{}{
	"decision":                {},
	"attempt_state":           {},
	"permit_state":            {},
	"permit_id":               {},
	"provider_ref":            {},
	"capture_ref":             {},
	"provider_code":           {},
	"reason_codes":            {},
	"amount_minor":            {},
	"currency":                {},
	"ap2_verified":            {},
	"flow_mode":               {},
	"ap2_context_id":          {},
	"ap2_task_id":             {},
	"payment_credential_ref":  {},
	"receipt_type":            {},
	"status":                  {},
	"reference":               {},
	"receipt_signed":          {},
	"receipt_format":          {},
	"receipt_sha256_hex":      {},
	"payment_id":              {},
	"order_id":                {},
	"psp_confirmation_id":     {},
	"network_confirmation_id": {},
	"issuer":                  {},
	"error_code":              {},
	"error_description":       {},
	"approval_id":             {},
	"reason":                  {},
	"protocol":                {},
	"spec_version":            {},
}

func filterNonSecretEventDetails(raw map[string]any) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]any)
	for k, val := range raw {
		if _, ok := allowedActivityEventKeys[k]; ok {
			out[k] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (r *PostgresRepository) hydratePaymentAttemptEvents(ctx context.Context, views []PaymentAttemptView) error {
	if len(views) == 0 {
		return nil
	}
	ids := make([]string, 0, len(views))
	idxByAttempt := make(map[string]int, len(views))
	for i := range views {
		if views[i].AttemptID == "" {
			continue
		}
		ids = append(ids, views[i].AttemptID)
		idxByAttempt[views[i].AttemptID] = i
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT attempt_id::text, sequence_no, event_type, occurred_at, event_source, payload_json
		FROM payment_evidence_events
		WHERE attempt_id = ANY($1)
		ORDER BY attempt_id, sequence_no ASC
	`, ids)
	if err != nil {
		// Gracefully preserve base attempt rows if evidence table is unavailable in legacy test DBs.
		if isEvidenceSchemaError(err) {
			return nil
		}
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			attemptID  string
			seqNo      int64
			evType     string
			occ        time.Time
			source     string
			payloadRaw []byte
		)
		if err := rows.Scan(&attemptID, &seqNo, &evType, &occ, &source, &payloadRaw); err != nil {
			return err
		}
		idx, ok := idxByAttempt[attemptID]
		if !ok {
			continue
		}
		var rawMap map[string]any
		if len(payloadRaw) > 0 {
			_ = json.Unmarshal(payloadRaw, &rawMap)
		}
		details := filterNonSecretEventDetails(rawMap)
		views[idx].LifecycleEvents = append(views[idx].LifecycleEvents, PaymentLifecycleEventView{
			SequenceNumber: seqNo,
			EventType:      evType,
			OccurredAt:     occ.UTC().Format(time.RFC3339),
			EventSource:    source,
			Details:        details,
		})
		if evType == "AP2_CORRELATION_RECORDED" && details != nil {
			if s, ok := details["ap2_context_id"].(string); ok && s != "" {
				v := s
				views[idx].AP2ContextID = &v
			}
			if s, ok := details["ap2_task_id"].(string); ok && s != "" {
				v := s
				views[idx].AP2TaskID = &v
			}
			if s, ok := details["payment_credential_ref"].(string); ok && s != "" {
				v := s
				views[idx].PaymentCredentialRef = &v
			}
			if views[idx].AP2FlowMode == nil {
				if s, ok := details["flow_mode"].(string); ok && s != "" {
					v := s
					views[idx].AP2FlowMode = &v
				}
			}
		} else if evType == "AP2_RECEIPT_RECORDED" && details != nil {
			if s, ok := details["reference"].(string); ok && s != "" {
				v := s
				views[idx].AP2ReceiptRef = &v
			}
			if s, ok := details["status"].(string); ok && s != "" {
				v := s
				views[idx].AP2ReceiptStatus = &v
			}
			if s, ok := details["receipt_format"].(string); ok && s != "" {
				v := s
				views[idx].AP2ReceiptFormat = &v
			}
			if s, ok := details["receipt_sha256_hex"].(string); ok && s != "" {
				v := s
				views[idx].AP2ReceiptSHA256 = &v
			}
		}
	}
	return rows.Err()
}

func (r *PostgresRepository) GetPaymentAttemptByTxID(ctx context.Context, txID string) (*PaymentAttemptView, error) {
	v, err := scanPaymentAttemptView(r.pool.QueryRow(ctx, selectPaymentAttemptViewSQL+" WHERE a.tx_id = $1", txID))
	if err != nil {
		return nil, err
	}
	slice := []PaymentAttemptView{*v}
	if err := r.hydratePaymentAttemptEvents(ctx, slice); err != nil {
		return nil, err
	}
	return &slice[0], nil
}

// ListPaymentAttemptsByOwner returns strictly owner-scoped payment attempts newest-first.
func (r *PostgresRepository) ListPaymentAttemptsByOwner(ctx context.Context, ownerUserID, statusFilter string, limit int) ([]PaymentAttemptView, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	where := "WHERE m.owner_user_id = $1"
	switch strings.ToLower(strings.TrimSpace(statusFilter)) {
	case "", "all":
	case "pending", "ask_user":
		where += " AND a.decision = 'ASK_USER' AND a.state = 'ASK_USER'"
	case "blocked":
		where += " AND (a.decision = 'BLOCK' OR a.state = 'BLOCKED')"
	case "completed", "succeeded":
		where += " AND a.state = 'SUCCEEDED'"
	case "cancelled", "aborted":
		where += " AND a.state IN ('ABORTED', 'EXPIRED')"
	case "failed":
		where += " AND a.state = 'FAILED'"
	case "awaiting":
		where += " AND a.state IN ('ASK_USER', 'HELD', 'SENT', 'PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'UNKNOWN')"
	}
	query := selectPaymentAttemptViewSQL + " " + where + " ORDER BY a.created_at DESC LIMIT $2"
	rows, err := r.pool.Query(ctx, query, ownerUserID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PaymentAttemptView
	for rows.Next() {
		v, err := scanPaymentAttemptView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := r.hydratePaymentAttemptEvents(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// CancelAskUserAttemptTx durably cancels a paused ASK_USER payment attempt owned by ownerUserID,
// voids any unconsumed approvals for that transaction, and appends VPEB + audit records atomically.
func (r *PostgresRepository) CancelAskUserAttemptTx(ctx context.Context, txID, ownerUserID, reason string, now time.Time) (*PaymentAttemptView, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var (
		attemptID string
		missionID string
		ownerID   string
		decision  string
		state     string
	)
	err = tx.QueryRow(ctx, `
		SELECT a.attempt_id::text, a.mission_id, m.owner_user_id::text, a.decision, a.state
		FROM payment_attempts a
		JOIN missions m ON m.mission_id = a.mission_id
		WHERE a.tx_id = $1
		FOR UPDATE OF a
	`, txID).Scan(&attemptID, &missionID, &ownerID, &decision, &state)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if ownerID != ownerUserID {
		return nil, ErrForbidden
	}
	if decision != "ASK_USER" || !lifecycle.CanTransitionAttempt(state, lifecycle.AttemptAborted) {
		return nil, ErrInvalidTransition
	}

	ts := now.UTC()
	trimmedReason := strings.TrimSpace(reason)
	if trimmedReason == "" {
		trimmedReason = "Cancelled by user during step-up review"
	}

	if _, err := tx.Exec(ctx, `
		UPDATE payment_attempts SET state = 'ABORTED', updated_at = $2 WHERE attempt_id = $1 AND state = 'ASK_USER'
	`, attemptID, ts); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE approvals SET voided_at = $3
		WHERE mission_id = $1 AND tx_id = $2 AND consumed_at IS NULL AND voided_at IS NULL
	`, missionID, txID, ts); err != nil {
		return nil, err
	}
	if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, nil,
		"user_cancelled:"+attemptID, "USER_CANCELLED", "USER",
		ts, ts, map[string]any{
			"actor_user_id": ownerUserID,
			"reason":        trimmedReason,
			"attempt_state": lifecycle.AttemptAborted,
		}); err != nil {
		return nil, err
	}
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType:   "PAYMENT_USER_CANCELLED",
		ActorType:   "USER",
		ActorID:     &ownerUserID,
		MissionID:   &missionID,
		AttemptID:   &attemptID,
		ReasonCodes: []string{"USER_CANCELLED"},
		Payload:     map[string]any{"tx_id": txID, "reason": trimmedReason},
		Now:         ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetPaymentAttemptByTxID(ctx, txID)
}

// ConsumerMerchantView exposes strictly non-secret merchant identity and verification status
// enriched with mission/activity associations belonging exclusively to the requesting user.
type ConsumerMerchantView struct {
	MerchantID             string     `json:"merchant_id"`
	DisplayName            string     `json:"display_name"`
	CanonicalDomain        string     `json:"canonical_domain"`
	AllowedSubdomains      []string   `json:"allowed_subdomains"`
	RegisteredPayeeID      string     `json:"registered_payee_id"`
	VerificationStatus     string     `json:"verification_status"`
	Status                 string     `json:"status"`
	AssociatedMissionIDs   []string   `json:"associated_mission_ids"`
	AssociatedMissionNames []string   `json:"associated_mission_names"`
	LastTxAt               *time.Time `json:"last_tx_at,omitempty"`
}

func (r *PostgresRepository) ListMerchantsForConsumer(ctx context.Context, ownerUserID string) ([]ConsumerMerchantView, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT mc.merchant_id, mc.display_name, mc.canonical_domain, mc.allowed_subdomains,
		       mc.registered_payee_id, mc.verification_status, mc.status,
		       COALESCE(array_agg(DISTINCT m.mission_id) FILTER (WHERE m.mission_id IS NOT NULL), '{}'),
		       COALESCE(array_agg(DISTINCT m.purpose) FILTER (WHERE m.purpose IS NOT NULL), '{}'),
		       MAX(a.created_at)
		FROM merchants mc
		LEFT JOIN payment_attempts a ON a.merchant_id = mc.merchant_id
		LEFT JOIN missions m ON m.mission_id = a.mission_id AND m.owner_user_id = $1
		GROUP BY mc.merchant_id, mc.display_name, mc.canonical_domain, mc.allowed_subdomains,
		         mc.registered_payee_id, mc.verification_status, mc.status
		ORDER BY mc.display_name ASC, mc.merchant_id ASC
	`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsumerMerchantView
	for rows.Next() {
		var m ConsumerMerchantView
		if err := rows.Scan(
			&m.MerchantID, &m.DisplayName, &m.CanonicalDomain, &m.AllowedSubdomains,
			&m.RegisteredPayeeID, &m.VerificationStatus, &m.Status,
			&m.AssociatedMissionIDs, &m.AssociatedMissionNames, &m.LastTxAt,
		); err != nil {
			return nil, err
		}
		if m.AllowedSubdomains == nil {
			m.AllowedSubdomains = []string{}
		}
		if m.AssociatedMissionIDs == nil {
			m.AssociatedMissionIDs = []string{}
		}
		if m.AssociatedMissionNames == nil {
			m.AssociatedMissionNames = []string{}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ConsumerCapabilityGrantView exposes non-secret grant status for the owning user's missions.
type ConsumerCapabilityGrantView struct {
	GrantID   string     `json:"grant_id"`
	MissionID string     `json:"mission_id"`
	Scope     string     `json:"scope"`
	Revoked   bool       `json:"revoked"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ConsumerAgentView exposes non-secret agent identity and user-scoped authority status.
// Never includes token hashes, private keys, or other users' missions/activity.
type ConsumerAgentView struct {
	AgentID                string                        `json:"agent_id"`
	DisplayName            string                        `json:"display_name"`
	RegistrationStatus     string                        `json:"registration_status"`
	AuthorityStatus        string                        `json:"authority_status"` // ACTIVE | REVOKED | NONE
	RequireEd25519         bool                          `json:"require_ed25519"`
	AssociatedMissionIDs   []string                      `json:"associated_mission_ids"`
	AssociatedMissionNames []string                      `json:"associated_mission_names"`
	CapabilityGrants       []ConsumerCapabilityGrantView `json:"capability_grants"`
	LastActivityAt         *time.Time                    `json:"last_activity_at,omitempty"`
}

func (r *PostgresRepository) ListAgentsForConsumer(ctx context.Context, ownerUserID string, now time.Time) ([]ConsumerAgentView, error) {
	ts := now.UTC()
	rows, err := r.pool.Query(ctx, `
		SELECT ag.agent_id, ag.display_name, ag.status, ag.require_ed25519,
		       COALESCE(array_agg(DISTINCT m.mission_id) FILTER (WHERE m.mission_id IS NOT NULL), '{}'),
		       COALESCE(array_agg(DISTINCT m.purpose) FILTER (WHERE m.purpose IS NOT NULL), '{}'),
		       MAX(GREATEST(COALESCE(m.updated_at, ag.created_at), COALESCE(a.created_at, ag.created_at)))
		FROM agents ag
		LEFT JOIN missions m ON m.agent_id = ag.agent_id AND m.owner_user_id = $1
		LEFT JOIN payment_attempts a ON a.agent_id = ag.agent_id AND a.mission_id = m.mission_id
		GROUP BY ag.agent_id, ag.display_name, ag.status, ag.require_ed25519, ag.created_at
		ORDER BY ag.display_name ASC, ag.agent_id ASC
	`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agents []ConsumerAgentView
	idxByID := make(map[string]int)
	for rows.Next() {
		var ag ConsumerAgentView
		var dbStatus string
		if err := rows.Scan(
			&ag.AgentID, &ag.DisplayName, &dbStatus, &ag.RequireEd25519,
			&ag.AssociatedMissionIDs, &ag.AssociatedMissionNames, &ag.LastActivityAt,
		); err != nil {
			return nil, err
		}
		if strings.ToUpper(dbStatus) == "ACTIVE" {
			ag.RegistrationStatus = "REGISTERED"
		} else {
			ag.RegistrationStatus = strings.ToUpper(dbStatus)
		}
		ag.AuthorityStatus = "NONE"
		ag.CapabilityGrants = []ConsumerCapabilityGrantView{}
		if ag.AssociatedMissionIDs == nil {
			ag.AssociatedMissionIDs = []string{}
		}
		if ag.AssociatedMissionNames == nil {
			ag.AssociatedMissionNames = []string{}
		}
		idxByID[ag.AgentID] = len(agents)
		agents = append(agents, ag)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	gRows, err := r.pool.Query(ctx, `
		SELECT cg.grant_id::text, cg.agent_id, cg.mission_id, cg.scope, cg.revoked, cg.revoked_at, cg.expires_at, m.status
		FROM capability_grants cg
		JOIN missions m ON m.mission_id = cg.mission_id
		WHERE m.owner_user_id = $1
		ORDER BY cg.issued_at DESC
	`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer gRows.Close()

	hasActive := make(map[string]bool)
	hasRevoked := make(map[string]bool)
	for gRows.Next() {
		var g ConsumerCapabilityGrantView
		var agID, missionStatus string
		if err := gRows.Scan(&g.GrantID, &agID, &g.MissionID, &g.Scope, &g.Revoked, &g.RevokedAt, &g.ExpiresAt, &missionStatus); err != nil {
			return nil, err
		}
		if idx, ok := idxByID[agID]; ok {
			agents[idx].CapabilityGrants = append(agents[idx].CapabilityGrants, g)
			if g.Scope == auth.CapabilityPaymentsCreate {
				if g.Revoked {
					hasRevoked[agID] = true
				} else if (g.ExpiresAt == nil || ts.Before(*g.ExpiresAt)) && missionStatus != lifecycle.MissionRevoked && missionStatus != lifecycle.MissionExpired {
					hasActive[agID] = true
				}
			}
		}
	}
	if err := gRows.Err(); err != nil {
		return nil, err
	}
	for i := range agents {
		id := agents[i].AgentID
		if hasActive[id] {
			agents[i].AuthorityStatus = "ACTIVE"
		} else if hasRevoked[id] {
			agents[i].AuthorityStatus = "REVOKED"
		}
	}
	return agents, nil
}

// ── Recovery Worker Store Implementation ────────────────────────────────────────────────

var _ recovery.ReconcileStore = (*PostgresRepository)(nil)

func (r *PostgresRepository) ExpireStaleHeldAttemptsTx(ctx context.Context, now time.Time, limit int) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()

	rows, err := tx.Query(ctx, `
		SELECT a.attempt_id::text, a.tx_id, a.mission_id, p.permit_id, a.amount_paise, a.quantity
		FROM payment_attempts a
		JOIN permits p ON p.attempt_id = a.attempt_id
		WHERE a.state = 'HELD' AND p.state = 'ISSUED' AND p.expires_at <= $1
		ORDER BY p.expires_at ASC
		LIMIT $2
		FOR UPDATE OF a, p SKIP LOCKED
	`, ts, limit)
	if err != nil {
		return 0, err
	}
	type staleItem struct {
		attemptID, txID, missionID, permitID string
		amount                               int64
		qty                                  int32
	}
	var items []staleItem
	for rows.Next() {
		var it staleItem
		if err := rows.Scan(&it.attemptID, &it.txID, &it.missionID, &it.permitID, &it.amount, &it.qty); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, it := range items {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'EXPIRED', updated_at = $2 WHERE attempt_id = $1", it.attemptID, ts); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'EXPIRED', updated_at = $2 WHERE permit_id = $1", it.permitID, ts); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, "UPDATE missions SET held_paise = GREATEST(held_paise - $2, 0), qty_held = GREATEST(qty_held - $3, 0), updated_at = $4 WHERE mission_id = $1", it.missionID, it.amount, it.qty, ts); err != nil {
			return 0, err
		}
		pidStale := it.permitID
		if err := appendEvidenceEventTx(ctx, tx, it.attemptID, it.txID, &pidStale,
			"permit_expired_recovery:"+it.permitID, "PERMIT_EXPIRED", "RECOVERY_WORKER",
			ts, ts, map[string]any{
				"permit_id":     it.permitID,
				"permit_state":  lifecycle.PermitExpired,
				"attempt_state": lifecycle.AttemptExpired,
			}); err != nil {
			return 0, err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_HOLD_EXPIRED",
			ActorType:   "RECOVERY_WORKER",
			MissionID:   &it.missionID,
			AttemptID:   &it.attemptID,
			ReasonCodes: []string{"PERMIT_EXPIRED"},
			Payload:     map[string]any{"permit_id": it.permitID, "released_paise": it.amount},
			Now:         ts,
		}); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(items), nil
}

func (r *PostgresRepository) ClaimReconcilableAttemptsTx(ctx context.Context, workerID string, now time.Time, leaseDuration, staleAfter time.Duration, maxAttempts, limit int) ([]recovery.ClaimedAttempt, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()
	leaseUntil := ts.Add(leaseDuration)
	staleCutoff := ts.Add(-staleAfter)

	rows, err := tx.Query(ctx, `
		SELECT a.attempt_id::text, a.tx_id, a.mission_id, p.permit_id, a.state,
		       COALESCE(a.provider_idempotency_key, ''), COALESCE(a.capture_idempotency_key, ''),
		       COALESCE(a.provider_ref, ''), a.amount_paise, a.quantity, a.reconcile_attempts
		FROM payment_attempts a
		JOIN permits p ON p.attempt_id = a.attempt_id
		WHERE (
		    a.state = 'UNKNOWN'
		    OR (a.state IN ('SENT', 'CAPTURE_SENT') AND a.updated_at <= $1)
		)
		  AND (a.reconcile_lease_until IS NULL OR a.reconcile_lease_until <= $2)
		  AND a.reconcile_attempts < $3
		ORDER BY a.updated_at ASC
		LIMIT $4
		FOR UPDATE OF a SKIP LOCKED
	`, staleCutoff, ts, maxAttempts, limit)
	if err != nil {
		return nil, err
	}
	var claimed []recovery.ClaimedAttempt
	for rows.Next() {
		var c recovery.ClaimedAttempt
		if err := rows.Scan(
			&c.AttemptID, &c.TxID, &c.MissionID, &c.PermitID, &c.State,
			&c.ProviderIdempotencyKey, &c.CaptureIdempotencyKey,
			&c.ProviderRef, &c.AmountPaise, &c.Quantity, &c.ReconcileAttempts,
		); err != nil {
			rows.Close()
			return nil, err
		}
		claimed = append(claimed, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range claimed {
		if _, err := tx.Exec(ctx, `
			UPDATE payment_attempts
			SET reconcile_lease_owner = $2,
			    reconcile_lease_until = $3,
			    reconcile_attempts = reconcile_attempts + 1,
			    last_reconciled_at = $4
			WHERE attempt_id = $1
		`, claimed[i].AttemptID, workerID, leaseUntil, ts); err != nil {
			return nil, err
		}
		claimed[i].ReconcileAttempts++
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (r *PostgresRepository) ApplyReconciliationOutcomeTx(ctx context.Context, workerID string, attempt recovery.ClaimedAttempt, status provider.StatusResult, queryErr error, now time.Time) (string, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()

	// Lock mission first for deadlock freedom.
	if _, err := tx.Exec(ctx, "SELECT 1 FROM missions WHERE mission_id = $1 FOR UPDATE", attempt.MissionID); err != nil {
		return "", err
	}
	var curState string
	var leaseOwner *string
	if err := tx.QueryRow(ctx, "SELECT state, reconcile_lease_owner FROM payment_attempts WHERE attempt_id = $1 FOR UPDATE", attempt.AttemptID).Scan(&curState, &leaseOwner); err != nil {
		return "", err
	}
	if leaseOwner == nil || *leaseOwner != workerID {
		return curState, tx.Commit(ctx)
	}
	if curState != lifecycle.AttemptSent && curState != lifecycle.AttemptCaptureSent && curState != lifecycle.AttemptUnknown {
		_, _ = tx.Exec(ctx, "UPDATE payment_attempts SET reconcile_lease_owner = NULL, reconcile_lease_until = NULL WHERE attempt_id = $1", attempt.AttemptID)
		return curState, tx.Commit(ctx)
	}

	clearLease := func() error {
		_, e := tx.Exec(ctx, "UPDATE payment_attempts SET reconcile_lease_owner = NULL, reconcile_lease_until = NULL, updated_at = $2 WHERE attempt_id = $1", attempt.AttemptID, ts)
		return e
	}

	// Never turn UNKNOWN/SENT/CAPTURE_SENT into FAILED or SUCCEEDED on query error or PENDING.
	if queryErr != nil || status.Status == provider.StatusPending || status.Status == "" {
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'UNKNOWN', reconcile_lease_owner = NULL, reconcile_lease_until = NULL, updated_at = $2 WHERE attempt_id = $1", attempt.AttemptID, ts); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'UNKNOWN_IN_DOUBT', retry_prohibited = TRUE, updated_at = $2 WHERE permit_id = $1", attempt.PermitID, ts); err != nil {
			return "", err
		}
		pidRU := attempt.PermitID
		if err := appendEvidenceEventTx(ctx, tx, attempt.AttemptID, attempt.TxID, &pidRU,
			"reconcile_still_unknown:"+attempt.PermitID+":"+ts.Format(time.RFC3339Nano), "RECONCILE_STILL_UNKNOWN", "RECOVERY_WORKER",
			ts, ts, map[string]any{
				"permit_id":     attempt.PermitID,
				"permit_state":  lifecycle.PermitUnknownInDoubt,
				"attempt_state": lifecycle.AttemptUnknown,
				"status":        status.Status,
			}); err != nil {
			return "", err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "RECONCILE_STILL_UNKNOWN",
			ActorType:   "RECOVERY_WORKER",
			ActorID:     &workerID,
			MissionID:   &attempt.MissionID,
			AttemptID:   &attempt.AttemptID,
			ReasonCodes: []string{"PROVIDER_TIMEOUT_UNKNOWN_STATE"},
			Payload:     map[string]any{"tx_id": attempt.TxID, "status": status.Status},
			Now:         ts,
		}); err != nil {
			return "", err
		}
		return lifecycle.AttemptUnknown, tx.Commit(ctx)
	}

	switch status.Status {
	case provider.StatusCaptured:
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'SUCCEEDED', provider_ref = COALESCE(NULLIF($2,''), provider_ref), capture_ref = COALESCE(NULLIF($3,''), capture_ref), reconcile_lease_owner = NULL, reconcile_lease_until = NULL, updated_at = $4 WHERE attempt_id = $1", attempt.AttemptID, status.ProviderRef, status.CaptureRef, ts); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'CAPTURED', provider_ref = COALESCE(NULLIF($2,''), provider_ref), capture_ref = COALESCE(NULLIF($3,''), capture_ref), retry_prohibited = TRUE, updated_at = $4 WHERE permit_id = $1", attempt.PermitID, status.ProviderRef, status.CaptureRef, ts); err != nil {
			return "", err
		}
		exhausted, err := convertHoldToSpentAndMaybeExhaustTx(ctx, tx, attempt.MissionID, attempt.AmountPaise, attempt.Quantity, ts)
		if err != nil {
			return "", err
		}
		pidRC := attempt.PermitID
		if err := appendEvidenceEventTx(ctx, tx, attempt.AttemptID, attempt.TxID, &pidRC,
			"captured:"+attempt.PermitID, "CAPTURED", "RECOVERY_WORKER",
			ts, ts, map[string]any{
				"permit_id":       attempt.PermitID,
				"permit_state":    lifecycle.PermitCaptured,
				"attempt_state":   lifecycle.AttemptSucceeded,
				"provider_ref":    status.ProviderRef,
				"capture_ref":     status.CaptureRef,
				"mission_used_up": exhausted,
			}); err != nil {
			return "", err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType: "RECONCILE_RESOLVED_CAPTURED",
			ActorType: "RECOVERY_WORKER",
			ActorID:   &workerID,
			MissionID: &attempt.MissionID,
			AttemptID: &attempt.AttemptID,
			Payload:   map[string]any{"tx_id": attempt.TxID, "capture_ref": status.CaptureRef, "mission_used_up": exhausted},
			Now:       ts,
		}); err != nil {
			return "", err
		}
		return lifecycle.AttemptSucceeded, tx.Commit(ctx)

	case provider.StatusAuthorized:
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'PROVIDER_AUTHORIZED', provider_ref = COALESCE(NULLIF($2,''), provider_ref), reconcile_lease_owner = NULL, reconcile_lease_until = NULL, updated_at = $3 WHERE attempt_id = $1", attempt.AttemptID, status.ProviderRef, ts); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'AUTHORIZED_AT_PROVIDER', provider_ref = COALESCE(NULLIF($2,''), provider_ref), retry_prohibited = FALSE, updated_at = $3 WHERE permit_id = $1", attempt.PermitID, status.ProviderRef, ts); err != nil {
			return "", err
		}
		pidRA := attempt.PermitID
		if err := appendEvidenceEventTx(ctx, tx, attempt.AttemptID, attempt.TxID, &pidRA,
			"provider_authorized:"+attempt.PermitID, "AUTHORIZED_AT_PROVIDER", "RECOVERY_WORKER",
			ts, ts, map[string]any{
				"permit_id":     attempt.PermitID,
				"permit_state":  lifecycle.PermitAuthorizedAtProvider,
				"attempt_state": lifecycle.AttemptProviderAuthorized,
				"provider_ref":  status.ProviderRef,
			}); err != nil {
			return "", err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType: "RECONCILE_RESOLVED_AUTHORIZED",
			ActorType: "RECOVERY_WORKER",
			ActorID:   &workerID,
			MissionID: &attempt.MissionID,
			AttemptID: &attempt.AttemptID,
			Payload:   map[string]any{"tx_id": attempt.TxID, "provider_ref": status.ProviderRef},
			Now:       ts,
		}); err != nil {
			return "", err
		}
		return lifecycle.AttemptProviderAuthorized, tx.Commit(ctx)

	case provider.StatusDeclined, provider.StatusNotFoundConfirmed:
		if _, err := tx.Exec(ctx, "UPDATE payment_attempts SET state = 'FAILED', provider_code = $2, reconcile_lease_owner = NULL, reconcile_lease_until = NULL, updated_at = $3 WHERE attempt_id = $1", attempt.AttemptID, status.Code, ts); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE permits SET state = 'PROVIDER_DECLINED', retry_prohibited = FALSE, updated_at = $2 WHERE permit_id = $1", attempt.PermitID, ts); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE missions SET held_paise = GREATEST(held_paise - $2, 0), qty_held = GREATEST(qty_held - $3, 0), updated_at = $4 WHERE mission_id = $1", attempt.MissionID, attempt.AmountPaise, attempt.Quantity, ts); err != nil {
			return "", err
		}
		pidRF := attempt.PermitID
		if err := appendEvidenceEventTx(ctx, tx, attempt.AttemptID, attempt.TxID, &pidRF,
			"provider_declined:"+attempt.PermitID, "PROVIDER_DECLINED", "RECOVERY_WORKER",
			ts, ts, map[string]any{
				"permit_id":     attempt.PermitID,
				"permit_state":  lifecycle.PermitProviderDeclined,
				"attempt_state": lifecycle.AttemptFailed,
				"provider_code": status.Code,
			}); err != nil {
			return "", err
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType: "RECONCILE_RESOLVED_FAILED",
			ActorType: "RECOVERY_WORKER",
			ActorID:   &workerID,
			MissionID: &attempt.MissionID,
			AttemptID: &attempt.AttemptID,
			Payload:   map[string]any{"tx_id": attempt.TxID, "provider_status": status.Status, "provider_code": status.Code},
			Now:       ts,
		}); err != nil {
			return "", err
		}
		return lifecycle.AttemptFailed, tx.Commit(ctx)

	default:
		if err := clearLease(); err != nil {
			return "", err
		}
		return curState, tx.Commit(ctx)
	}
}

// ── Audit Head Helper ───────────────────────────────────────────────────────────────────

func (r *PostgresRepository) GetAuditChainHead(ctx context.Context) (int64, [32]byte, error) {
	var seqNo int64
	var h []byte
	err := r.pool.QueryRow(ctx, "SELECT last_seq_no, last_hash FROM kynex_lock_audit_head()").Scan(&seqNo, &h)
	if err != nil {
		return 0, [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h)
	return seqNo, out, nil
}

// AppendChainedAuditEventTx exposes append-only audit chaining for tests and verification.
func (r *PostgresRepository) AppendChainedAuditEventTx(ctx context.Context, ev AuditEventInput) (int64, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	seq, err := appendChainedAuditEventTx(ctx, tx, ev)
	if err != nil {
		return 0, err
	}
	return seq, tx.Commit(ctx)
}

// ReconcileSingleAttempt safely reconciles one specific tx_id on demand using authoritative provider status.
func (r *PostgresRepository) ReconcileSingleAttempt(ctx context.Context, txID, workerID string, prov provider.Provider, now time.Time) (string, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()
	var c recovery.ClaimedAttempt
	err = tx.QueryRow(ctx, `
		SELECT a.attempt_id::text, a.tx_id, a.mission_id, p.permit_id, a.state,
		       COALESCE(a.provider_idempotency_key, ''), COALESCE(a.capture_idempotency_key, ''),
		       COALESCE(a.provider_ref, ''), a.amount_paise, a.quantity, a.reconcile_attempts
		FROM payment_attempts a
		JOIN permits p ON p.attempt_id = a.attempt_id
		WHERE a.tx_id = $1 AND a.state IN ('SENT', 'CAPTURE_SENT', 'UNKNOWN')
		FOR UPDATE OF a
	`, txID).Scan(
		&c.AttemptID, &c.TxID, &c.MissionID, &c.PermitID, &c.State,
		&c.ProviderIdempotencyKey, &c.CaptureIdempotencyKey,
		&c.ProviderRef, &c.AmountPaise, &c.Quantity, &c.ReconcileAttempts,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	leaseUntil := ts.Add(30 * time.Second)
	if _, err := tx.Exec(ctx, `
		UPDATE payment_attempts
		SET reconcile_lease_owner = $2, reconcile_lease_until = $3, reconcile_attempts = reconcile_attempts + 1, last_reconciled_at = $4
		WHERE attempt_id = $1
	`, c.AttemptID, workerID, leaseUntil, ts); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	idemKey := c.ProviderIdempotencyKey
	if c.State == lifecycle.AttemptCaptureSent && c.CaptureIdempotencyKey != "" {
		idemKey = c.CaptureIdempotencyKey
	}
	status, qErr := prov.QueryStatus(ctx, idemKey, c.ProviderRef)
	return r.ApplyReconciliationOutcomeTx(ctx, workerID, c, status, qErr, now.UTC())
}

// CheckOwnerOrAdminMission verifies a mission exists and belongs to userID (if not admin).
func (r *PostgresRepository) GetMissionForOwner(ctx context.Context, missionID, ownerUserID string) (*MissionView, error) {
	mv, err := r.GetMission(ctx, missionID)
	if err != nil {
		return nil, err
	}
	if mv.OwnerUserID != ownerUserID {
		return nil, ErrForbidden
	}
	return mv, nil
}

func checkCapabilityTx(ctx context.Context, tx pgx.Tx, agentID, missionID, scope string, now time.Time) *auth.CapabilityError {
	var revoked bool
	var expiresAt *time.Time
	err := tx.QueryRow(ctx, `
		SELECT revoked, expires_at FROM capability_grants
		WHERE agent_id = $1 AND mission_id = $2 AND scope = $3
		ORDER BY issued_at DESC LIMIT 1
	`, agentID, missionID, scope).Scan(&revoked, &expiresAt)
	if err != nil {
		return &auth.CapabilityError{Code: "CAPABILITY_NOT_GRANTED", Message: "missing capability grant"}
	}
	if revoked {
		return &auth.CapabilityError{Code: "CAPABILITY_REVOKED", Message: "capability grant revoked"}
	}
	if expiresAt != nil && !now.UTC().Before(*expiresAt) {
		return &auth.CapabilityError{Code: "CAPABILITY_EXPIRED", Message: "capability grant expired"}
	}
	return nil
}

func loadMerchantSnapshotTx(ctx context.Context, tx pgx.Tx, merchantID string) (*worker.AuthoritativeMerchantPayload, error) {
	var (
		rec    worker.RustMerchantRecord
		status string
		jwk    []byte
	)
	err := tx.QueryRow(ctx, `
		SELECT merchant_id, display_name, canonical_domain, allowed_subdomains,
		       registered_payee_id, verification_status, ap2_public_jwk, status
		FROM merchants WHERE merchant_id = $1
	`, merchantID).Scan(
		&rec.MerchantID, &rec.DisplayName, &rec.CanonicalDomain, &rec.AllowedSubdomains,
		&rec.RegisteredPayeeID, &rec.VerificationStatus, &jwk, &status,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if rec.AllowedSubdomains == nil {
		rec.AllowedSubdomains = []string{}
	}
	if len(jwk) > 0 {
		rec.PublicJWK = json.RawMessage(jwk)
	} else {
		rec.PublicJWK = json.RawMessage("null")
	}

	kRows, err := tx.Query(ctx, `
		SELECT key_id, key_version, public_key_bytes, status, expires_at
		FROM merchant_keys WHERE merchant_id = $1 ORDER BY key_version ASC
	`, merchantID)
	if err != nil {
		return nil, err
	}
	defer kRows.Close()
	var keys []worker.RustMerchantKeyRecord
	for kRows.Next() {
		var (
			k      worker.RustMerchantKeyRecord
			pubRaw []byte
			exp    *time.Time
		)
		if err := kRows.Scan(&k.KeyID, &k.KeyVersion, &pubRaw, &k.Status, &exp); err != nil {
			return nil, err
		}
		ints := make([]int, len(pubRaw))
		for i, b := range pubRaw {
			ints[i] = int(b)
		}
		k.PublicKeyBytes = ints
		if exp != nil {
			ts := exp.UTC().Unix()
			k.ExpiresAtUnixTS = &ts
		}
		keys = append(keys, k)
	}
	if err := kRows.Err(); err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []worker.RustMerchantKeyRecord{}
	}

	var prevPaid int
	_ = tx.QueryRow(ctx, "SELECT 1 FROM payment_attempts WHERE merchant_id = $1 AND state = 'SUCCEEDED' LIMIT 1", merchantID).Scan(&prevPaid)

	return &worker.AuthoritativeMerchantPayload{
		Merchant:       rec,
		Keys:           keys,
		PreviouslyPaid: prevPaid == 1,
		StatusActive:   status == "ACTIVE",
	}, nil
}

func loadApprovalSnapshotForUpdateTx(ctx context.Context, tx pgx.Tx, approvalID string) (*worker.AuthoritativeApprovalPayload, error) {
	var (
		a                    worker.AuthoritativeApprovalPayload
		mDigest, tag         []byte
		issuedAt, expiresAt  time.Time
		consumedAt, voidedAt *time.Time
		amount               int64
	)
	err := tx.QueryRow(ctx, `
		SELECT approval_id, mission_id, mission_version, COALESCE(mission_digest_sha256, ''::bytea),
		       tx_id, checkout_hash, merchant_id, payee_id, amount_paise, currency,
		       signing_key_id, hmac_tag, issued_at, expires_at, consumed_at, voided_at
		FROM approvals WHERE approval_id = $1 FOR UPDATE
	`, approvalID).Scan(
		&a.ApprovalID, &a.MissionID, &a.MissionVersion, &mDigest,
		&a.TxID, &a.CheckoutHash, &a.MerchantID, &a.PayeeID, &amount, &a.Currency,
		&a.SigningKeyID, &tag, &issuedAt, &expiresAt, &consumedAt, &voidedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	a.AmountPaise = uint64(amount)
	a.MissionDigestHex = hex.EncodeToString(mDigest)
	a.HMACTagHex = hex.EncodeToString(tag)
	a.IssuedAtUnixTS = issuedAt.UTC().Unix()
	a.ExpiresAtUnixTS = expiresAt.UTC().Unix()
	a.Consumed = consumedAt != nil
	a.Voided = voidedAt != nil
	return &a, nil
}

func computeRequestEnvelopeFP(agentID string, req worker.RustAuthorizationRequest) ([32]byte, error) {
	var reqMap any
	raw, err := json.Marshal(req)
	if err != nil {
		return [32]byte{}, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&reqMap); err != nil {
		return [32]byte{}, err
	}
	if m, ok := reqMap.(map[string]any); ok {
		m["evaluation_unix_ts"] = nil
		if _, exists := m["seller_quote"]; !exists {
			m["seller_quote"] = nil
		}
		if _, exists := m["ap2_bundle"]; !exists {
			m["ap2_bundle"] = nil
		}
	}
	return crypto.CanonicalSHA256(map[string]any{
		"schema_version": crypto.CanonicalRequestV1,
		"auth_agent_id":  agentID,
		"request":        reqMap,
	})
}

func redactPermitHMACInResponse(r worker.RustAuthorizationResponse) map[string]any {
	var permitMap any
	if r.Permit != nil {
		permitMap = map[string]any{
			"permit_id":               r.Permit.PermitID,
			"tx_id":                   r.Permit.TxID,
			"mission_id":              r.Permit.MissionID,
			"mission_version":         r.Permit.MissionVersion,
			"agent_id":                r.Permit.AgentID,
			"merchant_id":             r.Permit.MerchantID,
			"payee_id":                r.Permit.PayeeID,
			"authorized_amount_paise": r.Permit.AuthorizedAmountPaise,
			"currency":                r.Permit.Currency,
			"checkout_hash":           r.Permit.CheckoutHash,
			"issued_at_unix_ts":       r.Permit.IssuedAtUnixTS,
			"expires_at_unix_ts":      r.Permit.ExpiresAtUnixTS,
			"status":                  "ISSUED_NOT_DISPATCHED",
		}
	}
	return map[string]any{
		"tx_id":                  r.TxID,
		"authenticated_agent_id": r.AuthenticatedAgentID,
		"claimed_agent_id":       r.ClaimedAgentID,
		"mission_id":             r.MissionID,
		"expected_amount_paise":  r.ExpectedAmountPaise,
		"requested_amount_paise": r.RequestedAmountPaise,
		"currency":               r.Currency,
		"merchant_id":            r.MerchantID,
		"checkout_domain":        r.CheckoutDomain,
		"payee_id":               r.PayeeID,
		"decision":               r.Decision,
		"reason_codes":           r.ReasonCodes,
		"permit_issued":          r.Permit != nil && r.Decision == "ALLOW",
		"permit":                 permitMap,
		"is_idempotent_replay":   true,
		"ap2_verified":           r.AP2Verified,
		"settlement_status":      "NOT_SETTLED",
	}
}

func ptrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func permitIDPtr(p *worker.RustPermit) *string {
	if p == nil {
		return nil
	}
	id := p.PermitID
	return &id
}

func versionPtr(m *MissionView) *uint64 {
	if m == nil {
		return nil
	}
	v := m.CurrentVersion
	return &v
}

// resumeAskUserAttemptTx safely re-evaluates and (if approved and valid) transitions an existing
// paused ASK_USER payment_attempts row to HELD with an issued permit inside the caller's locked tx.
// The original immutable payment_evidence_snapshots row is NEVER modified; new lifecycle events
// are appended to payment_evidence_events.
func resumeAskUserAttemptTx(
	ctx context.Context,
	tx pgx.Tx,
	attemptID string,
	agentID string,
	req worker.RustAuthorizationRequest,
	mView *MissionView,
	missionSnap *worker.AuthoritativeMissionPayload,
	riskCtx *AuthorizeRiskContext,
	replayedTazama bool,
	ts time.Time,
	evalFn func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error),
) (*AuthorizeTxResult, error) {
	// Re-check agent status & capability grant inside the locked transaction.
	var agentJWK []byte
	var agentStatus string
	if err := tx.QueryRow(ctx, "SELECT status, ap2_public_jwk FROM agents WHERE agent_id = $1", agentID).Scan(&agentStatus, &agentJWK); err != nil || agentStatus != "ACTIVE" {
		return nil, errors.New("agent inactive or not found")
	}
	if capErr := checkCapabilityTx(ctx, tx, agentID, req.MissionID, auth.CapabilityPaymentsCreate, ts); capErr != nil {
		reasons := []string{capErr.Code}
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, nil,
			"resume_cap_denied:"+attemptID+":"+ts.Format(time.RFC3339Nano), "RESUME_BLOCKED", "GO_GATEWAY",
			ts, ts, map[string]any{"reason_codes": reasons, "tx_id": req.TxID}); err != nil {
			return nil, err
		}
		seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_RESUME_BLOCKED",
			ActorType:   "AGENT",
			ActorID:     &agentID,
			MissionID:   &req.MissionID,
			AttemptID:   &attemptID,
			ReasonCodes: reasons,
			Payload:     map[string]any{"tx_id": req.TxID},
			Now:         ts,
		})
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &AuthorizeTxResult{
			AttemptID:        attemptID,
			DecisionOverride: "BLOCK",
			ReasonOverride:   reasons,
			AuditSeqNo:       seq,
		}, nil
	}

	// If caller did not pass approval_token explicitly, look up the latest active user approval
	// bound strictly to this (mission_id, tx_id, mission_version).
	if (req.ApprovalToken == nil || strings.TrimSpace(*req.ApprovalToken) == "") && mView != nil {
		var latestApprID string
		qErr := tx.QueryRow(ctx, `
			SELECT approval_id FROM approvals
			WHERE mission_id = $1 AND tx_id = $2 AND mission_version = $3
			  AND consumed_at IS NULL AND voided_at IS NULL AND expires_at > $4
			ORDER BY issued_at DESC LIMIT 1 FOR UPDATE
		`, req.MissionID, req.TxID, mView.CurrentVersion, ts).Scan(&latestApprID)
		if qErr == nil && latestApprID != "" {
			req.ApprovalToken = &latestApprID
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		} else {
			// Still awaiting authenticated consumer approval — leave row in ASK_USER.
			var existingResp []byte
			_ = tx.QueryRow(ctx, "SELECT COALESCE(response_json, '{}'::jsonb) FROM payment_attempts WHERE attempt_id = $1", attemptID).Scan(&existingResp)
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return &AuthorizeTxResult{
				AttemptID:        attemptID,
				DecisionOverride: "ASK_USER",
				ReasonOverride:   []string{"AWAITING_USER_APPROVAL"},
				ReplayResponse:   json.RawMessage(existingResp),
			}, nil
		}
	}

	merchantSnap, err := loadMerchantSnapshotTx(ctx, tx, req.MerchantID)
	if err != nil {
		return nil, err
	}
	var apprSnap *worker.AuthoritativeApprovalPayload
	if req.ApprovalToken != nil && *req.ApprovalToken != "" {
		apprSnap, err = loadApprovalSnapshotForUpdateTx(ctx, tx, *req.ApprovalToken)
		if err != nil {
			return nil, err
		}
	}
	var recentTS []int64
	if mView != nil {
		windowStart := ts.Add(-time.Duration(mView.VelocityWindowSecs) * time.Second)
		vRows, err := tx.Query(ctx, `
			SELECT EXTRACT(EPOCH FROM created_at)::bigint
			FROM payment_attempts
			WHERE agent_id = $1 AND mission_id = $2 AND created_at >= $3 AND attempt_id <> $4
		`, agentID, req.MissionID, windowStart, attemptID)
		if err != nil {
			return nil, err
		}
		for vRows.Next() {
			var tsec int64
			if err := vRows.Scan(&tsec); err == nil {
				recentTS = append(recentTS, tsec)
			}
		}
		vRows.Close()
	}

	var effEvidence *worker.ExternalRiskEvidence
	var requireExt bool
	if riskCtx != nil {
		requireExt = riskCtx.RequireExternalRisk
		if riskCtx.Evidence != nil {
			evCopy := *riskCtx.Evidence
			if replayedTazama {
				evCopy.Verdict = "REPLAYED"
				detail := "Tazama evaluationID already persisted in durable risk_evaluations"
				evCopy.Detail = &detail
			}
			effEvidence = &evCopy
		}
	}

	evalInput := worker.AuthoritativeEvalInput{
		AuthenticatedAgentID:    agentID,
		Mission:                 missionSnap,
		Merchant:                merchantSnap,
		Approval:                apprSnap,
		RecentAttemptTimestamps: recentTS,
		AP2LeafAlreadyConsumed:  false,
		ExternalRisk:            effEvidence,
		RequireExternalRisk:     requireExt,
		Request:                 req,
	}
	if len(agentJWK) > 0 {
		evalInput.AgentAP2PublicJWK = json.RawMessage(agentJWK)
	}
	out, err := evalFn(evalInput)
	if err != nil {
		return nil, err
	}

	// Single-use AP2 leaf check.
	if out.AP2ClosedLeafHash != nil && *out.AP2ClosedLeafHash != "" && out.Response.Decision == "ALLOW" {
		var exists int
		if qErr := tx.QueryRow(ctx, "SELECT 1 FROM consumed_ap2_mandates WHERE closed_payment_leaf_hash = $1", *out.AP2ClosedLeafHash).Scan(&exists); qErr == nil {
			out.Response.Decision = "BLOCK"
			out.Response.Permit = nil
			out.Response.ReasonCodes = []string{"AP2_MANDATE_ALREADY_CONSUMED"}
			out.ApprovalConsumed = false
		}
	}

	if out.Response.Decision == "ASK_USER" {
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, nil,
			"resume_still_ask:"+attemptID+":"+ts.Format(time.RFC3339Nano), "RESUME_STILL_AWAITING_APPROVAL", "RUST_CORE",
			ts, ts, map[string]any{"reason_codes": out.Response.ReasonCodes}); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &AuthorizeTxResult{Output: out, AttemptID: attemptID}, nil
	}

	if out.Response.Decision != "ALLOW" || out.Response.Permit == nil {
		// Record resume block on the existing attempt without issuing a permit or touching the provider.
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, nil,
			"resume_blocked:"+attemptID+":"+ts.Format(time.RFC3339Nano), "RESUME_BLOCKED", "RUST_CORE",
			ts, ts, map[string]any{"reason_codes": out.Response.ReasonCodes, "decision": out.Response.Decision}); err != nil {
			return nil, err
		}
		seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType:   "PAYMENT_RESUME_BLOCKED",
			ActorType:   "AGENT",
			ActorID:     &agentID,
			MissionID:   &req.MissionID,
			AttemptID:   &attemptID,
			ReasonCodes: out.Response.ReasonCodes,
			Payload:     map[string]any{"tx_id": req.TxID, "decision": out.Response.Decision},
			Now:         ts,
		})
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &AuthorizeTxResult{Output: out, AttemptID: attemptID, AuditSeqNo: seq}, nil
	}

	// ALLOW path: atomically reserve budget, consume AP2 leaf + approval, transition ASK_USER -> HELD, insert permit.
	p := out.Response.Permit
	tag, err := tx.Exec(ctx, `
		UPDATE missions
		SET held_paise = held_paise + $1,
		    qty_held = qty_held + $2,
		    updated_at = $3
		WHERE mission_id = $4
		  AND agent_id = $5
		  AND status = 'ACTIVE'
		  AND current_version = $6
		  AND $3 BETWEEN valid_from AND expires_at
		  AND spent_paise + held_paise + $1 <= max_total_paise
		  AND qty_bought + qty_held + $2 <= max_total_qty
	`, int64(p.AuthorizedAmountPaise), int32(out.TxQuantity), ts, p.MissionID, agentID, p.MissionVersion)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, auth.ErrMissionHoldRejected
	}

	if out.AP2ClosedLeafHash != nil && *out.AP2ClosedLeafHash != "" {
		cTag, err := tx.Exec(ctx, `
			INSERT INTO consumed_ap2_mandates (closed_payment_leaf_hash, attempt_id, agent_id, consumed_at)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (closed_payment_leaf_hash) DO NOTHING
		`, *out.AP2ClosedLeafHash, attemptID, agentID, ts)
		if err != nil {
			return nil, err
		}
		if cTag.RowsAffected() == 0 {
			_ = tx.Rollback(ctx)
			out.Response.Decision = "BLOCK"
			out.Response.Permit = nil
			out.Response.ReasonCodes = []string{"AP2_MANDATE_ALREADY_CONSUMED"}
			return &AuthorizeTxResult{Output: out, AttemptID: attemptID}, nil
		}
	}

	if out.ApprovalConsumed && req.ApprovalToken != nil && *req.ApprovalToken != "" {
		aTag, err := tx.Exec(ctx, `
			UPDATE approvals SET consumed_at = $2
			WHERE approval_id = $1 AND mission_version = $3 AND consumed_at IS NULL AND voided_at IS NULL
		`, *req.ApprovalToken, ts, p.MissionVersion)
		if err != nil {
			return nil, err
		}
		if aTag.RowsAffected() == 0 {
			_ = tx.Rollback(ctx)
			out.Response.Decision = "BLOCK"
			out.Response.Permit = nil
			out.Response.ReasonCodes = []string{"APPROVAL_REPLAY_DETECTED"}
			return &AuthorizeTxResult{Output: out, AttemptID: attemptID}, nil
		}
	}

	fpBytes, fpErr := hex.DecodeString(out.RequestFingerprintHex)
	if fpErr != nil || len(fpBytes) != 32 {
		sum, _ := computeRequestEnvelopeFP(agentID, req)
		fpBytes = sum[:]
	}
	respJSON, _ := json.Marshal(redactPermitHMACInResponse(out.Response))
	uTag, err := tx.Exec(ctx, `
		UPDATE payment_attempts
		SET decision = 'ALLOW',
		    state = 'HELD',
		    reason_codes = $2,
		    ap2_closed_leaf_hash = COALESCE($3, ap2_closed_leaf_hash),
		    response_json = $4,
		    idempotency_key = $5,
		    request_fingerprint_sha256 = $6,
		    updated_at = $7
		WHERE attempt_id = $1 AND state = 'ASK_USER'
	`, attemptID, out.Response.ReasonCodes, out.AP2ClosedLeafHash, respJSON, req.IdempotencyKey, fpBytes, ts)
	if err != nil {
		return nil, err
	}
	if uTag.RowsAffected() == 0 {
		return nil, ErrInvalidTransition
	}

	var quoteDigestBytes []byte
	if out.SellerQuoteDigestHex != nil && *out.SellerQuoteDigestHex != "" {
		if b, dErr := hex.DecodeString(*out.SellerQuoteDigestHex); dErr == nil && len(b) == 32 {
			quoteDigestBytes = b
		}
	}
	mDigestBytes, _ := hex.DecodeString(p.MissionDigestHex)
	pDigestBytes, _ := hex.DecodeString(ptrStr(out.PermitCanonicalDigestHex))
	pTagBytes, _ := hex.DecodeString(p.HMACTagHex)
	_, err = tx.Exec(ctx, `
		INSERT INTO permits (
			permit_id, attempt_id, tx_id, mission_id, mission_version, mission_digest_sha256,
			agent_id, merchant_id, payee_id, authorized_amount_paise, authorized_quantity,
			currency, checkout_hash, seller_quote_digest_sha256, canonical_digest_sha256,
			hmac_tag, signing_key_id, state, retry_prohibited, issued_at, expires_at, updated_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,'ISSUED',FALSE,$18,$19,$20
		)
	`,
		p.PermitID, attemptID, p.TxID, p.MissionID, p.MissionVersion, mDigestBytes,
		agentID, p.MerchantID, p.PayeeID, int64(p.AuthorizedAmountPaise), int32(out.TxQuantity),
		p.Currency, p.CheckoutHash, quoteDigestBytes, pDigestBytes,
		pTagBytes, p.SigningKeyID, time.Unix(p.IssuedAtUnixTS, 0).UTC(), time.Unix(p.ExpiresAtUnixTS, 0).UTC(), ts,
	)
	if err != nil {
		return nil, err
	}

	pID := permitIDPtr(out.Response.Permit)
	if out.ApprovalConsumed && req.ApprovalToken != nil && *req.ApprovalToken != "" {
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
			"approval_consumed:"+*req.ApprovalToken, "USER_APPROVAL_CONSUMED", "GO_GATEWAY",
			ts, ts, map[string]any{"approval_id": *req.ApprovalToken}); err != nil {
			return nil, err
		}
	}
	if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
		"resumed_allow:"+p.PermitID, "AUTHORIZATION_RESUMED_ALLOW", "RUST_CORE",
		ts, ts, map[string]any{
			"decision":      "ALLOW",
			"reason_codes":  out.Response.ReasonCodes,
			"attempt_state": lifecycle.AttemptHeld,
			"permit_id":     p.PermitID,
			"ap2_verified":  out.Response.AP2Verified,
		}); err != nil {
		return nil, err
	}
	if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
		"permit_issued:"+p.PermitID, "PERMIT_ISSUED", "RUST_CORE",
		time.Unix(p.IssuedAtUnixTS, 0).UTC(), ts, map[string]any{
			"permit_id":     p.PermitID,
			"permit_state":  lifecycle.PermitIssued,
			"attempt_state": lifecycle.AttemptHeld,
			"expires_at":    time.Unix(p.ExpiresAtUnixTS, 0).UTC().Format(time.RFC3339),
		}); err != nil {
		return nil, err
	}
	seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType:   "PAYMENT_AUTHORIZE_ALLOW",
		ActorType:   "AGENT",
		ActorID:     &agentID,
		MissionID:   &p.MissionID,
		AttemptID:   &attemptID,
		ReasonCodes: out.Response.ReasonCodes,
		Payload: map[string]any{
			"tx_id":         req.TxID,
			"resumed":       true,
			"permit_id":     p.PermitID,
			"amount_paise":  p.AuthorizedAmountPaise,
			"ap2_verified":  out.Response.AP2Verified,
			"approval_used": req.ApprovalToken,
		},
		Now: ts,
	})
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &AuthorizeTxResult{Output: out, AttemptID: attemptID, AuditSeqNo: seq}, nil
}

// recordInitialAuthorizationEventsTx appends ordered lifecycle events for a new payment attempt.
// AP2 requests additionally record explicit intake, AP2 verification, and authorization-start events;
// non-AP2 requests preserve their exact existing event sequence.
func recordInitialAuthorizationEventsTx(
	ctx context.Context,
	tx pgx.Tx,
	attemptID string,
	mView *MissionView,
	req worker.RustAuthorizationRequest,
	out *worker.AuthoritativeEvalOutput,
	attemptState string,
	ts time.Time,
) error {
	pID := permitIDPtr(out.Response.Permit)
	if len(req.AP2Bundle) > 0 {
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
			"payment_received:"+attemptID, "PAYMENT_REQUEST_RECEIVED", "GO_GATEWAY",
			ts, ts, map[string]any{
				"tx_id":         req.TxID,
				"mission_id":    mView.MissionID,
				"merchant_id":   req.MerchantID,
				"payee_id":      req.PayeeID,
				"amount_minor":  req.PriceBreakdown.FinalPayablePaise,
				"currency":      req.Currency,
				"attempt_state": lifecycle.AttemptReceived,
				"protocol":      "AP2",
			}); err != nil {
			return err
		}
		if out.Response.AP2Verified != nil {
			if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
				"ap2_verify_started:"+attemptID, "AP2_VERIFICATION_STARTED", "RUST_CORE",
				ts, ts, map[string]any{
					"tx_id":        req.TxID,
					"protocol":     "AP2",
					"spec_version": "v0.2",
				}); err != nil {
				return err
			}
			if *out.Response.AP2Verified {
				if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
					"ap2_verify_result:"+attemptID, "AP2_VERIFICATION_PASSED", "RUST_CORE",
					ts, ts, map[string]any{
						"tx_id":        req.TxID,
						"ap2_verified": true,
					}); err != nil {
					return err
				}
			} else {
				if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
					"ap2_verify_result:"+attemptID, "AP2_VERIFICATION_FAILED", "RUST_CORE",
					ts, ts, map[string]any{
						"tx_id":        req.TxID,
						"ap2_verified": false,
						"reason_codes": out.Response.ReasonCodes,
					}); err != nil {
					return err
				}
			}
		}
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
			"auth_started:"+attemptID, "AUTHORIZATION_STARTED", "RUST_CORE",
			ts, ts, map[string]any{
				"tx_id":           req.TxID,
				"mission_id":      mView.MissionID,
				"mission_version": mView.CurrentVersion,
			}); err != nil {
			return err
		}
	}
	if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
		"auth_eval:"+attemptID, "AUTHORIZATION_EVALUATED", "RUST_CORE",
		ts, ts, map[string]any{
			"decision":      out.Response.Decision,
			"reason_codes":  out.Response.ReasonCodes,
			"attempt_state": attemptState,
			"amount_minor":  req.PriceBreakdown.FinalPayablePaise,
			"currency":      req.Currency,
			"ap2_verified":  out.Response.AP2Verified,
		}); err != nil {
		return err
	}
	if out.ApprovalConsumed && req.ApprovalToken != nil && *req.ApprovalToken != "" {
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
			"approval_consumed:"+*req.ApprovalToken, "USER_APPROVAL_CONSUMED", "GO_GATEWAY",
			ts, ts, map[string]any{
				"approval_id": *req.ApprovalToken,
			}); err != nil {
			return err
		}
	}
	if attemptState == lifecycle.AttemptHeld && out.Response.Permit != nil {
		if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
			"permit_issued:"+out.Response.Permit.PermitID, "PERMIT_ISSUED", "RUST_CORE",
			time.Unix(out.Response.Permit.IssuedAtUnixTS, 0).UTC(), ts, map[string]any{
				"permit_id":     out.Response.Permit.PermitID,
				"permit_state":  lifecycle.PermitIssued,
				"attempt_state": lifecycle.AttemptHeld,
				"expires_at":    time.Unix(out.Response.Permit.ExpiresAtUnixTS, 0).UTC().Format(time.RFC3339),
			}); err != nil {
			return err
		}
	}
	return nil
}

// UpdateMerchantAP2PublicJWKTx replaces a registered merchant's EC P-256 public JWK atomically.
// Private JWKs containing scalar "d" are strictly rejected.
func (r *PostgresRepository) UpdateMerchantAP2PublicJWKTx(
	ctx context.Context,
	merchantID string,
	ap2PublicJWK json.RawMessage,
	actorID string,
	now time.Time,
) (*MerchantView, error) {
	trimmed := strings.TrimSpace(string(ap2PublicJWK))
	if trimmed == "" || trimmed == "null" || !strings.HasPrefix(trimmed, "{") {
		return nil, errors.New("ap2_public_jwk must be a non-null JSON object")
	}
	var jwkMap map[string]any
	if err := json.Unmarshal([]byte(trimmed), &jwkMap); err != nil {
		return nil, errors.New("ap2_public_jwk must be valid JSON")
	}
	if _, hasPriv := jwkMap["d"]; hasPriv {
		return nil, errors.New("ap2_public_jwk must not contain private field 'd'")
	}
	kty, _ := jwkMap["kty"].(string)
	crv, _ := jwkMap["crv"].(string)
	x, _ := jwkMap["x"].(string)
	y, _ := jwkMap["y"].(string)
	if kty != "EC" || crv != "P-256" || strings.TrimSpace(x) == "" || strings.TrimSpace(y) == "" {
		return nil, errors.New("ap2_public_jwk must be an EC P-256 public JWK with x and y coordinates")
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	ts := now.UTC()
	var exists int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM merchants WHERE merchant_id = $1 FOR UPDATE", merchantID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE merchants SET ap2_public_jwk = $2, updated_at = $3 WHERE merchant_id = $1
	`, merchantID, []byte(trimmed), ts); err != nil {
		return nil, err
	}
	actor := actorID
	kid, _ := jwkMap["kid"].(string)
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "MERCHANT_AP2_KEY_UPDATED",
		ActorType: "ADMIN",
		ActorID:   &actor,
		Payload:   map[string]any{"merchant_id": merchantID, "kty": kty, "crv": crv, "kid": kid},
		Now:       ts,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetMerchantWithKeys(ctx, merchantID)
}

// RecordAP2EvidenceEventTx appends a non-secret AP2 correlation or receipt event and audit record
// to an existing payment_attempts row atomically.
func (r *PostgresRepository) RecordAP2EvidenceEventTx(
	ctx context.Context,
	attemptID, txID string,
	permitID *string,
	missionID string,
	agentID string,
	dedupKey string,
	eventType string,
	auditEventType string,
	payload map[string]any,
	now time.Time,
) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	ts := now.UTC()
	if _, err := tx.Exec(ctx, "SELECT 1 FROM payment_attempts WHERE attempt_id = $1 FOR UPDATE", attemptID); err != nil {
		return err
	}
	if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, permitID, dedupKey, eventType, "GO_GATEWAY", ts, ts, payload); err != nil {
		return err
	}
	if auditEventType != "" {
		var mPtr, aPtr *string
		if missionID != "" {
			m := missionID
			mPtr = &m
		}
		if attemptID != "" {
			a := attemptID
			aPtr = &a
		}
		if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
			EventType: auditEventType,
			ActorType: "AGENT",
			ActorID:   &agentID,
			MissionID: mPtr,
			AttemptID: aPtr,
			Payload:   payload,
			Now:       ts,
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
