package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/payguard/gateway/internal/evidence"
)

// ErrEvidenceSchemaMissing indicates PostgreSQL is connected, but the VPEB evidence tables
// or least-privilege grants from migration 0006_vpeb_evidence are missing.
var ErrEvidenceSchemaMissing = errors.New("PostgreSQL VPEB evidence tables or privileges (migration 0006_vpeb_evidence) are missing")

func isEvidenceSchemaError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "42501")
}

// CheckEvidenceStoreReady verifies that the PostgreSQL VPEB tables exist and the active role
// holds SELECT and INSERT privileges on both append-only tables.
func (r *PostgresRepository) CheckEvidenceStoreReady(ctx context.Context) error {
	if r == nil || r.pool == nil {
		return errors.New("database pool unavailable")
	}
	var snapExists, eventsExists bool
	var snapSelect, snapInsert, eventsSelect, eventsInsert bool
	err := r.pool.QueryRow(ctx, `
		SELECT
			to_regclass('public.payment_evidence_snapshots') IS NOT NULL,
			to_regclass('public.payment_evidence_events') IS NOT NULL,
			CASE WHEN to_regclass('public.payment_evidence_snapshots') IS NOT NULL
				THEN has_table_privilege(current_user, 'public.payment_evidence_snapshots', 'SELECT')
				ELSE FALSE END,
			CASE WHEN to_regclass('public.payment_evidence_snapshots') IS NOT NULL
				THEN has_table_privilege(current_user, 'public.payment_evidence_snapshots', 'INSERT')
				ELSE FALSE END,
			CASE WHEN to_regclass('public.payment_evidence_events') IS NOT NULL
				THEN has_table_privilege(current_user, 'public.payment_evidence_events', 'SELECT')
				ELSE FALSE END,
			CASE WHEN to_regclass('public.payment_evidence_events') IS NOT NULL
				THEN has_table_privilege(current_user, 'public.payment_evidence_events', 'INSERT')
				ELSE FALSE END
	`).Scan(&snapExists, &eventsExists, &snapSelect, &snapInsert, &eventsSelect, &eventsInsert)
	if err != nil {
		if isEvidenceSchemaError(err) {
			return fmt.Errorf("%w: %v", ErrEvidenceSchemaMissing, err)
		}
		return err
	}
	var missing []string
	if !snapExists {
		missing = append(missing, "table public.payment_evidence_snapshots")
	} else {
		if !snapSelect {
			missing = append(missing, "SELECT on public.payment_evidence_snapshots")
		}
		if !snapInsert {
			missing = append(missing, "INSERT on public.payment_evidence_snapshots")
		}
	}
	if !eventsExists {
		missing = append(missing, "table public.payment_evidence_events")
	} else {
		if !eventsSelect {
			missing = append(missing, "SELECT on public.payment_evidence_events")
		}
		if !eventsInsert {
			missing = append(missing, "INSERT on public.payment_evidence_events")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing %s", ErrEvidenceSchemaMissing, strings.Join(missing, ", "))
	}
	return nil
}

// StoredEvidenceBundleData bundles an owner-scoped attempt record, its immutable Rust snapshot,
// and its verified append-only lifecycle event chain.
type StoredEvidenceBundleData struct {
	OwnerUserID string
	Meta        evidence.AttemptStateMeta
}

func bundleIDForAttempt(attemptID string) string {
	clean := strings.ReplaceAll(attemptID, "-", "")
	if len(clean) > 20 {
		clean = clean[:20]
	}
	return "VPEB_" + strings.ToUpper(clean)
}

func saveEvidenceSnapshotTx(
	ctx context.Context,
	tx pgx.Tx,
	attemptID string,
	txID string,
	permitID *string,
	ownerUserID string,
	missionID string,
	missionVersion uint64,
	agentID string,
	merchantID string,
	rustSnapshotRaw json.RawMessage,
	createdAt time.Time,
) error {
	if len(rustSnapshotRaw) == 0 {
		return nil
	}
	canonBytes, err := evidence.RFC8785MarshalRaw(rustSnapshotRaw)
	if err != nil {
		return fmt.Errorf("canonicalize VPEB snapshot: %w", err)
	}
	sum := sha256.Sum256(canonBytes)
	bundleID := bundleIDForAttempt(attemptID)

	_, err = tx.Exec(ctx, `
		INSERT INTO payment_evidence_snapshots (
			attempt_id, bundle_id, tx_id, permit_id, owner_user_id,
			mission_id, mission_version, agent_id, merchant_id,
			schema_version, snapshot_json, canonical_snapshot_bytes,
			snapshot_sha256, created_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (attempt_id) DO NOTHING
	`,
		attemptID, bundleID, txID, permitID, ownerUserID,
		missionID, missionVersion, agentID, merchantID,
		evidence.SchemaVersion, []byte(rustSnapshotRaw), canonBytes,
		sum[:], createdAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("insert VPEB snapshot: %w", err)
	}
	return nil
}

// appendEvidenceEventTx appends a strictly ordered, RFC 8785 hash-chained lifecycle event
// inside the caller's PostgreSQL transaction. Duplicate (attempt_id, dedup_key) deliveries
// are silently skipped without corrupting sequence continuity.
func appendEvidenceEventTx(
	ctx context.Context,
	tx pgx.Tx,
	attemptID string,
	txID string,
	permitID *string,
	dedupKey string,
	eventType string,
	source string,
	occurredAt time.Time,
	recordedAt time.Time,
	payload map[string]any,
) error {
	// Idempotent deduplication check
	var existing int
	err := tx.QueryRow(ctx, `
		SELECT 1 FROM payment_evidence_events WHERE attempt_id = $1 AND dedup_key = $2
	`, attemptID, dedupKey).Scan(&existing)
	if err == nil {
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check evidence event dedup: %w", err)
	}

	var lastSeq int64
	var prevHash string
	err = tx.QueryRow(ctx, `
		SELECT sequence_no, event_hash
		FROM payment_evidence_events
		WHERE attempt_id = $1
		ORDER BY sequence_no DESC
		LIMIT 1
	`, attemptID).Scan(&lastSeq, &prevHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			lastSeq = 0
			prevHash = evidence.GenesisEventHashHex
		} else {
			return fmt.Errorf("read latest evidence event: %w", err)
		}
	}

	eventID, err := newUUIDv4()
	if err != nil {
		return err
	}
	if payload == nil {
		payload = map[string]any{}
	}
	occ := occurredAt.UTC()
	rec := recordedAt.UTC()
	if rec.IsZero() {
		rec = occ
	}

	ev := evidence.LifecycleEvent{
		EventID:        eventID,
		PermitID:       permitID,
		TxID:           txID,
		SequenceNumber: lastSeq + 1,
		EventType:      eventType,
		OccurredAt:     occ.Format(time.RFC3339),
		RecordedAt:     rec.Format(time.RFC3339),
		EventSource:    source,
		Payload:        payload,
		PrevEventHash:  prevHash,
	}
	canonBytes, hashHex, err := evidence.ComputeEventHash(ev)
	if err != nil {
		return fmt.Errorf("hash evidence event: %w", err)
	}
	ev.EventHash = hashHex

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal evidence event payload: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO payment_evidence_events (
			event_id, attempt_id, tx_id, permit_id, sequence_no,
			dedup_key, event_type, occurred_at, recorded_at, event_source,
			payload_json, canonical_event_bytes, prev_event_hash, event_hash
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (attempt_id, dedup_key) DO NOTHING
	`,
		ev.EventID, attemptID, txID, permitID, ev.SequenceNumber,
		dedupKey, ev.EventType, occ, rec, ev.EventSource,
		payloadJSON, canonBytes, ev.PrevEventHash, ev.EventHash,
	)
	if err != nil {
		return fmt.Errorf("insert evidence event: %w", err)
	}
	return nil
}

// GetEvidenceByPermitOrTx retrieves an attempt's persisted evidence snapshot and verifies
// both the snapshot SHA-256 digest and the lifecycle event hash chain before returning.
func (r *PostgresRepository) GetEvidenceByPermitOrTx(ctx context.Context, id string) (*StoredEvidenceBundleData, error) {
	rows, err := r.queryEvidenceAttempts(ctx, `
		WHERE p.permit_id = $1 OR a.tx_id = $1
		LIMIT 1
	`, id)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return &rows[0], nil
}

// ListEvidenceForUser retrieves all user-owned attempts matching the export filter,
// verifying every snapshot digest and event hash chain before returning.
func (r *PostgresRepository) ListEvidenceForUser(ctx context.Context, filter evidence.ExportFilter) ([]StoredEvidenceBundleData, error) {
	var clauses []string
	var args []any
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	clauses = append(clauses, fmt.Sprintf("m.owner_user_id = %s", addArg(filter.OwnerUserID)))

	if filter.From != nil {
		clauses = append(clauses, fmt.Sprintf("a.created_at >= %s", addArg(filter.From.UTC())))
	}
	if filter.To != nil {
		clauses = append(clauses, fmt.Sprintf("a.created_at <= %s", addArg(filter.To.UTC())))
	}
	if filter.PermitID != "" {
		clauses = append(clauses, fmt.Sprintf("p.permit_id = %s", addArg(filter.PermitID)))
	}
	if filter.TxID != "" {
		clauses = append(clauses, fmt.Sprintf("a.tx_id = %s", addArg(filter.TxID)))
	}
	if len(filter.TxIDs) > 0 {
		clauses = append(clauses, fmt.Sprintf("a.tx_id = ANY(%s)", addArg(filter.TxIDs)))
	}
	if filter.Merchant != "" {
		clauses = append(clauses, fmt.Sprintf("LOWER(a.merchant_id) = LOWER(%s)", addArg(filter.Merchant)))
	}
	if filter.Assistant != "" {
		clauses = append(clauses, fmt.Sprintf("LOWER(a.agent_id) = LOWER(%s)", addArg(filter.Assistant)))
	}
	if filter.Outcome != "" && strings.ToLower(filter.Outcome) != "all" {
		switch strings.ToLower(filter.Outcome) {
		case "blocked":
			clauses = append(clauses, "a.decision = 'BLOCK'")
		case "completed":
			clauses = append(clauses, "a.state = 'SUCCEEDED'")
		case "failed":
			clauses = append(clauses, "a.state = 'FAILED'")
		case "awaiting":
			clauses = append(clauses, "a.state IN ('ASK_USER', 'HELD', 'SENT', 'PROVIDER_AUTHORIZED', 'CAPTURE_SENT')")
		case "cancelled":
			clauses = append(clauses, "a.state IN ('ABORTED', 'EXPIRED')")
		}
	}
	if q := strings.TrimSpace(filter.Search); q != "" {
		p := addArg("%" + strings.ToLower(q) + "%")
		clauses = append(clauses, fmt.Sprintf("(LOWER(a.tx_id) LIKE %s OR LOWER(a.merchant_id) LIKE %s OR LOWER(COALESCE(p.permit_id, '')) LIKE %s)", p, p, p))
	}

	whereSQL := "WHERE " + strings.Join(clauses, " AND ") + " ORDER BY a.created_at ASC"
	return r.queryEvidenceAttempts(ctx, whereSQL, args...)
}

func (r *PostgresRepository) queryEvidenceAttempts(ctx context.Context, whereSQL string, args ...any) ([]StoredEvidenceBundleData, error) {
	query := `
		SELECT a.attempt_id::text, a.tx_id, a.agent_id, a.mission_id, m.owner_user_id::text,
		       a.mission_version, a.merchant_id, a.payee_id, a.checkout_hash,
		       a.amount_paise, a.quantity, a.currency, a.decision, a.state, a.reason_codes,
		       p.permit_id, p.state, a.provider_ref, a.capture_ref, a.provider_code,
		       a.provider_idempotency_key, a.capture_idempotency_key,
		       p.issued_at, p.expires_at, a.created_at, a.updated_at,
		       s.bundle_id, s.snapshot_json, s.canonical_snapshot_bytes, s.snapshot_sha256,
		       ag.status,
		       cg.grant_id::text, cg.scope, cg.revoked, cg.expires_at
		FROM payment_attempts a
		JOIN missions m ON m.mission_id = a.mission_id
		LEFT JOIN permits p ON p.attempt_id = a.attempt_id
		LEFT JOIN payment_evidence_snapshots s ON s.attempt_id = a.attempt_id
		LEFT JOIN agents ag ON ag.agent_id = a.agent_id
		LEFT JOIN LATERAL (
			SELECT grant_id, scope, revoked, expires_at
			FROM capability_grants
			WHERE agent_id = a.agent_id AND mission_id = a.mission_id
			ORDER BY issued_at DESC
			LIMIT 1
		) cg ON TRUE
	` + whereSQL

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		if isEvidenceSchemaError(err) {
			return nil, fmt.Errorf("%w: %v", ErrEvidenceSchemaMissing, err)
		}
		return nil, err
	}
	defer rows.Close()

	var results []StoredEvidenceBundleData
	for rows.Next() {
		var (
			d               StoredEvidenceBundleData
			amount          int64
			qty             int32
			bundleID        *string
			snapJSON        []byte
			canonSnapBytes  []byte
			snapSHA256      []byte
			agentStatus     *string
			grantID         *string
			grantScope      *string
			grantRevoked    *bool
			grantExpiresAt  *time.Time
		)
		if err := rows.Scan(
			&d.Meta.AttemptID, &d.Meta.TxID, &d.Meta.AgentID, &d.Meta.MissionID, &d.OwnerUserID,
			&d.Meta.MissionVersion, &d.Meta.MerchantID, &d.Meta.PayeeID, &d.Meta.CheckoutHash,
			&amount, &qty, &d.Meta.Currency, &d.Meta.Decision, &d.Meta.AttemptState, &d.Meta.ReasonCodes,
			&d.Meta.PermitID, &d.Meta.PermitState, &d.Meta.ProviderRef, &d.Meta.CaptureRef, &d.Meta.ProviderCode,
			&d.Meta.ProviderIdempotencyKey, &d.Meta.CaptureIdempotencyKey,
			&d.Meta.PermitIssuedAt, &d.Meta.PermitExpiresAt, &d.Meta.CreatedAt, &d.Meta.UpdatedAt,
			&bundleID, &snapJSON, &canonSnapBytes, &snapSHA256,
			&agentStatus,
			&grantID, &grantScope, &grantRevoked, &grantExpiresAt,
		); err != nil {
			return nil, err
		}
		d.Meta.OwnerUserID = d.OwnerUserID
		if amount > 0 {
			d.Meta.AmountMinor = uint64(amount)
		}
		if qty > 0 {
			d.Meta.Quantity = uint32(qty)
		}
		if agentStatus != nil {
			switch strings.ToUpper(*agentStatus) {
			case "ACTIVE":
				d.Meta.AgentRegistrationStatus = "REGISTERED"
			default:
				d.Meta.AgentRegistrationStatus = strings.ToUpper(*agentStatus)
			}
		} else {
			d.Meta.AgentRegistrationStatus = "UNKNOWN"
		}
		if grantID != nil && grantRevoked != nil {
			var expStr *string
			if grantExpiresAt != nil {
				s := grantExpiresAt.UTC().Format(time.RFC3339)
				expStr = &s
			}
			mid := d.Meta.MissionID
			d.Meta.CapabilityGrant = &evidence.CapabilitySnapshot{
				GrantID:   grantID,
				Scope:     grantScope,
				MissionID: &mid,
				Revoked:   *grantRevoked,
				ExpiresAt: expStr,
			}
			active := !*grantRevoked && d.Meta.AgentRegistrationStatus == "REGISTERED" &&
				(grantExpiresAt == nil || d.Meta.CreatedAt.Before(*grantExpiresAt))
			d.Meta.AgentAuthorityActive = active
		}

		if bundleID != nil && len(canonSnapBytes) > 0 && len(snapSHA256) == 32 {
			sum := sha256.Sum256(canonSnapBytes)
			if !bytes.Equal(sum[:], snapSHA256) {
				return nil, fmt.Errorf("%w: persisted snapshot SHA-256 mismatch for tx_id=%s", evidence.ErrIntegrityCorrupted, d.Meta.TxID)
			}
			reCanon, err := evidence.RFC8785MarshalRaw(snapJSON)
			if err != nil {
				return nil, fmt.Errorf("%w: persisted snapshot JSON invalid for tx_id=%s: %v", evidence.ErrIntegrityCorrupted, d.Meta.TxID, err)
			}
			reSum := sha256.Sum256(reCanon)
			if !bytes.Equal(reSum[:], snapSHA256) {
				return nil, fmt.Errorf("%w: snapshot_json tampered vs snapshot_sha256 for tx_id=%s", evidence.ErrIntegrityCorrupted, d.Meta.TxID)
			}
			d.Meta.BundleID = *bundleID
			d.Meta.RustSnapshotRaw = json.RawMessage(snapJSON)
		} else {
			d.Meta.BundleID = bundleIDForAttempt(d.Meta.AttemptID)
			d.Meta.SnapshotMissing = true
		}

		results = append(results, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Load and verify ordered lifecycle events for each attempt, and populate recorded user decision evidence.
	for i := range results {
		evs, err := r.loadAndVerifyEvidenceEvents(ctx, results[i].Meta.AttemptID)
		if err != nil {
			return nil, err
		}
		results[i].Meta.Events = evs

		// Check recorded user approval (never exposes HMAC tag or secrets).
		var (
			apprID     string
			actorID    string
			issuedAt   time.Time
			consumedAt *time.Time
			voidedAt   *time.Time
		)
		aErr := r.pool.QueryRow(ctx, `
			SELECT approval_id, approved_by_user_id::text, issued_at, consumed_at, voided_at
			FROM approvals
			WHERE mission_id = $1 AND tx_id = $2
			ORDER BY issued_at DESC
			LIMIT 1
		`, results[i].Meta.MissionID, results[i].Meta.TxID).Scan(&apprID, &actorID, &issuedAt, &consumedAt, &voidedAt)
		if aErr == nil {
			action := "APPROVE_ONCE"
			outcome := "APPROVAL_ISSUED"
			tsStr := issuedAt.UTC().Format(time.RFC3339)
			if consumedAt != nil {
				outcome = "APPROVED_AND_CONSUMED"
				tsStr = consumedAt.UTC().Format(time.RFC3339)
			} else if voidedAt != nil {
				outcome = "APPROVAL_VOIDED"
				tsStr = voidedAt.UTC().Format(time.RFC3339)
			}
			results[i].Meta.UserDecisionMeta = &evidence.UserDecisionSection{
				ApprovalID:            &apprID,
				AuthenticatedActorRef: &actorID,
				RecordedAction:        &action,
				DecisionOutcome:       &outcome,
				DecisionTimestamp:     &tsStr,
			}
		} else if !errors.Is(aErr, pgx.ErrNoRows) {
			if isEvidenceSchemaError(aErr) {
				return nil, fmt.Errorf("%w: %v", ErrEvidenceSchemaMissing, aErr)
			}
			return nil, aErr
		}

		// Override/populate with explicit USER_CANCELLED event if recorded.
		for _, ev := range evs {
			if ev.EventType == "USER_CANCELLED" {
				action := "CANCEL_PAYMENT"
				outcome := "CANCELLED_BY_USER"
				tsStr := ev.OccurredAt
				var actorRef *string
				if rawActor, ok := ev.Payload["actor_user_id"].(string); ok && rawActor != "" {
					actorRef = &rawActor
				}
				results[i].Meta.UserDecisionMeta = &evidence.UserDecisionSection{
					RecordedAction:        &action,
					AuthenticatedActorRef: actorRef,
					DecisionOutcome:       &outcome,
					DecisionTimestamp:     &tsStr,
				}
				break
			}
		}
	}
	return results, nil
}

func (r *PostgresRepository) loadAndVerifyEvidenceEvents(ctx context.Context, attemptID string) ([]evidence.LifecycleEvent, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT event_id::text, permit_id, tx_id, sequence_no, event_type,
		       occurred_at, recorded_at, event_source, payload_json,
		       canonical_event_bytes, prev_event_hash, event_hash
		FROM payment_evidence_events
		WHERE attempt_id = $1
		ORDER BY sequence_no ASC
	`, attemptID)
	if err != nil {
		if isEvidenceSchemaError(err) {
			return nil, fmt.Errorf("%w: %v", ErrEvidenceSchemaMissing, err)
		}
		return nil, err
	}
	defer rows.Close()

	var events []evidence.LifecycleEvent
	for rows.Next() {
		var (
			ev         evidence.LifecycleEvent
			occ, rec   time.Time
			payloadRaw []byte
			canonRaw   []byte
		)
		if err := rows.Scan(
			&ev.EventID, &ev.PermitID, &ev.TxID, &ev.SequenceNumber, &ev.EventType,
			&occ, &rec, &ev.EventSource, &payloadRaw,
			&canonRaw, &ev.PrevEventHash, &ev.EventHash,
		); err != nil {
			return nil, err
		}
		ev.OccurredAt = occ.UTC().Format(time.RFC3339)
		ev.RecordedAt = rec.UTC().Format(time.RFC3339)
		if len(payloadRaw) > 0 {
			dec := json.NewDecoder(bytes.NewReader(payloadRaw))
			dec.UseNumber()
			if err := dec.Decode(&ev.Payload); err != nil {
				return nil, fmt.Errorf("%w: invalid payload_json on event %s: %v", evidence.ErrIntegrityCorrupted, ev.EventID, err)
			}
		}
		if ev.Payload == nil {
			ev.Payload = map[string]any{}
		}
		// Verify canonical_event_bytes matches recomputed hash of row fields
		reCanon, computedHash, err := evidence.ComputeEventHash(ev)
		if err != nil {
			return nil, fmt.Errorf("%w: compute event hash for %s: %v", evidence.ErrIntegrityCorrupted, ev.EventID, err)
		}
		if !bytes.Equal(reCanon, canonRaw) || computedHash != ev.EventHash {
			return nil, fmt.Errorf("%w: event row tampering detected for event %s (seq %d)", evidence.ErrIntegrityCorrupted, ev.EventID, ev.SequenceNumber)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := evidence.VerifyEventChain(events); err != nil {
		return nil, err
	}
	return events, nil
}

// CheckOwnerEvidenceAccess returns true if the user owns the attempt; avoids leaking existence details.
func (r *PostgresRepository) GetOwnerUserIDByPermitOrTx(ctx context.Context, id string) (string, error) {
	var owner string
	err := r.pool.QueryRow(ctx, `
		SELECT m.owner_user_id::text
		FROM payment_attempts a
		JOIN missions m ON m.mission_id = a.mission_id
		LEFT JOIN permits p ON p.attempt_id = a.attempt_id
		WHERE p.permit_id = $1 OR a.tx_id = $1
		LIMIT 1
	`, id).Scan(&owner)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return owner, nil
}

// AppendEvidenceEventByAttemptID exposes transactional event append for tests & reconciliation.
func (r *PostgresRepository) AppendEvidenceEventByAttemptID(ctx context.Context, attemptID, txID string, permitID *string, dedupKey, eventType, source string, occurredAt, recordedAt time.Time, payload map[string]any) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize sequence allocation per attempt
	if _, err := tx.Exec(ctx, "SELECT 1 FROM payment_attempts WHERE attempt_id = $1 FOR UPDATE", attemptID); err != nil {
		return err
	}
	if err := appendEvidenceEventTx(ctx, tx, attemptID, txID, permitID, dedupKey, eventType, source, occurredAt, recordedAt, payload); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// VerifyStoredEvidenceHash helper exported for tests.
func VerifyStoredEvidenceHash(canonical []byte, expectedSHA256Hex string) bool {
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]) == expectedSHA256Hex
}
