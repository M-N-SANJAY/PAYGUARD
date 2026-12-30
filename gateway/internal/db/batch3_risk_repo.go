package db

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/lifecycle"
	"github.com/payguard/gateway/internal/worker"
)

var ErrTazamaReplay = errors.New("tazama evaluationID already recorded")

// PreflightAuthorizeResult holds a read-only (no row lock) snapshot prior to calling Tazama.
type PreflightAuthorizeResult struct {
	MissionOwnerUserID string
	MissionSnap        *worker.AuthoritativeMissionPayload
	MerchantSnap       *worker.AuthoritativeMerchantPayload
	ApprovalSnap       *worker.AuthoritativeApprovalPayload
	RecentAttemptTS    []int64
	AgentAP2PublicJWK  json.RawMessage
	SkipExternalRisk   bool
	SkipReason         string
}

// PreflightAuthorizeSnapshot loads read-only state WITHOUT acquiring any FOR UPDATE lock so
// external Tazama HTTP/NATS calls never execute inside a PostgreSQL transaction or row lock.
func (r *PostgresRepository) PreflightAuthorizeSnapshot(
	ctx context.Context,
	agentID string,
	req worker.RustAuthorizationRequest,
	now time.Time,
) (*PreflightAuthorizeResult, error) {
	ts := now.UTC()
	out := &PreflightAuthorizeResult{}

	// Replay check (agent_id, idempotency_key)
	var existingID string
	if err := r.pool.QueryRow(ctx,
		"SELECT attempt_id::text FROM payment_attempts WHERE agent_id = $1 AND idempotency_key = $2",
		agentID, req.IdempotencyKey,
	).Scan(&existingID); err == nil {
		out.SkipExternalRisk = true
		out.SkipReason = "IDEMPOTENT_REPLAY"
		return out, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// Duplicate tx_id check (allow preflight to continue when resuming a paused ASK_USER attempt)
	var existingState, existingDecision string
	if err := r.pool.QueryRow(ctx,
		"SELECT attempt_id::text, state, decision FROM payment_attempts WHERE tx_id = $1",
		req.TxID,
	).Scan(&existingID, &existingState, &existingDecision); err == nil {
		if !(existingState == lifecycle.AttemptAskUser && existingDecision == "ASK_USER" && req.ApprovalToken != nil && *req.ApprovalToken != "") {
			out.SkipExternalRisk = true
			out.SkipReason = "DUPLICATE_TX_ID"
			return out, nil
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// Load mission (read-only)
	mView, err := scanMissionView(r.pool.QueryRow(ctx, selectMissionWithVersionSQL+" WHERE m.mission_id = $1", req.MissionID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			out.SkipExternalRisk = true
			out.SkipReason = "MISSION_NOT_FOUND"
			return out, nil
		}
		return nil, err
	}
	out.MissionOwnerUserID = mView.OwnerUserID
	out.MissionSnap = &worker.AuthoritativeMissionPayload{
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

	// Read-only agent check
	var agentJWK []byte
	var agentStatus string
	if err := r.pool.QueryRow(ctx, "SELECT status, ap2_public_jwk FROM agents WHERE agent_id = $1", agentID).Scan(&agentStatus, &agentJWK); err != nil || agentStatus != "ACTIVE" {
		out.SkipExternalRisk = true
		out.SkipReason = "AGENT_INACTIVE"
		return out, nil
	}
	if len(agentJWK) > 0 {
		out.AgentAP2PublicJWK = json.RawMessage(agentJWK)
	}

	// Read-only capability check (propagate DB errors fail-closed; only skip on ErrNoRows).
	var capExists int
	err = r.pool.QueryRow(ctx, `
		SELECT 1 FROM capability_grants
		WHERE agent_id = $1 AND mission_id = $2 AND scope = $3
		  AND revoked = FALSE AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $4)
		LIMIT 1
	`, agentID, req.MissionID, auth.CapabilityPaymentsCreate, ts).Scan(&capExists)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			out.SkipExternalRisk = true
			out.SkipReason = "CAPABILITY_MISSING"
			return out, nil
		}
		return nil, err
	}

	// Merchant snapshot (read-only via short tx)
	rtx, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer rtx.Rollback(ctx)
	out.MerchantSnap, err = loadMerchantSnapshotTx(ctx, rtx, req.MerchantID)
	if err != nil {
		return nil, err
	}
	if req.ApprovalToken != nil && *req.ApprovalToken != "" {
		out.ApprovalSnap, err = loadApprovalSnapshotReadOnlyTx(ctx, rtx, *req.ApprovalToken)
		if err != nil {
			return nil, err
		}
	}
	windowStart := ts.Add(-time.Duration(mView.VelocityWindowSecs) * time.Second)
	vRows, err := rtx.Query(ctx, `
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
			out.RecentAttemptTS = append(out.RecentAttemptTS, tsec)
		}
	}
	vRows.Close()
	return out, nil
}

func loadApprovalSnapshotReadOnlyTx(ctx context.Context, tx pgx.Tx, approvalID string) (*worker.AuthoritativeApprovalPayload, error) {
	var a worker.AuthoritativeApprovalPayload
	var mDigest, tag []byte
	var issuedAt, expiresAt time.Time
	var consumedAt, voidedAt *time.Time
	err := tx.QueryRow(ctx, `
		SELECT approval_id, mission_id, mission_version, COALESCE(mission_digest_sha256, '\x'::bytea),
		       tx_id, checkout_hash, merchant_id, payee_id, amount_paise, currency,
		       signing_key_id, hmac_tag, issued_at, expires_at, consumed_at, voided_at
		FROM approvals WHERE approval_id = $1
	`, approvalID).Scan(
		&a.ApprovalID, &a.MissionID, &a.MissionVersion, &mDigest,
		&a.TxID, &a.CheckoutHash, &a.MerchantID, &a.PayeeID, &a.AmountPaise, &a.Currency,
		&a.SigningKeyID, &tag, &issuedAt, &expiresAt, &consumedAt, &voidedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	a.MissionDigestHex = hex.EncodeToString(mDigest)
	a.HMACTagHex = hex.EncodeToString(tag)
	a.IssuedAtUnixTS = issuedAt.UTC().Unix()
	a.ExpiresAtUnixTS = expiresAt.UTC().Unix()
	a.Consumed = consumedAt != nil
	a.Voided = voidedAt != nil
	return &a, nil
}

// HasSeenTazamaEvaluationID checks durable storage for replayed Tazama evaluation IDs.
func (r *PostgresRepository) HasSeenTazamaEvaluationID(ctx context.Context, evalID string) (bool, error) {
	if evalID == "" {
		return false, nil
	}
	var exists int
	err := r.pool.QueryRow(ctx, "SELECT 1 FROM risk_evaluations WHERE tazama_evaluation_id = $1 LIMIT 1", evalID).Scan(&exists)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// RiskEvaluationRecord carries durable Tazama evidence to persist alongside payment authorization.
type RiskEvaluationRecord struct {
	EvaluationID          string
	AttemptID             *string
	TxID                  string
	MissionID             *string
	TazamaEvaluationID    string
	TazamaMsgID           string
	EndToEndID            string
	TenantID              string
	PolicyVersion         string
	ProviderName          string
	Verdict               string // CLEAR | ASK_USER | BLOCK | ERROR
	TazamaStatus          string
	TypologyScore         *float64
	AlertThreshold        *float64
	InterdictionThreshold *float64
	ReasonCodes           []string
	EvidenceDigestHex     string
	EvidenceJSON          json.RawMessage
	LatencyMs             int64
	EvaluatedAt           time.Time
}

func mapDBRiskVerdict(raw string) string {
	switch raw {
	case "CLEAR", "ASK_USER", "BLOCK":
		return raw
	default:
		return "ERROR"
	}
}

func insertRiskEvaluationTx(ctx context.Context, tx pgx.Tx, rec RiskEvaluationRecord) (string, error) {
	evalUUID := rec.EvaluationID
	if evalUUID == "" {
		var err error
		evalUUID, err = newUUIDv4()
		if err != nil {
			return "", err
		}
	}
	var tazID *string
	if rec.TazamaEvaluationID != "" {
		v := rec.TazamaEvaluationID
		tazID = &v
	}
	var digestBytes []byte
	if rec.EvidenceDigestHex != "" {
		if b, err := hex.DecodeString(rec.EvidenceDigestHex); err == nil && len(b) == 32 {
			digestBytes = b
		}
	}
	var evJSON any
	if len(rec.EvidenceJSON) > 0 && json.Valid(rec.EvidenceJSON) {
		evJSON = []byte(rec.EvidenceJSON)
	}
	reasons := rec.ReasonCodes
	if reasons == nil {
		reasons = []string{}
	}
	tenant := rec.TenantID
	if tenant == "" {
		tenant = "DEFAULT"
	}
	provName := rec.ProviderName
	if provName == "" {
		provName = "tazama-v4.0.0"
	}
	ts := rec.EvaluatedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	latency := int(rec.LatencyMs)
	if latency < 0 {
		latency = 0
	}

	_, err := tx.Exec(ctx, `
		INSERT INTO risk_evaluations (
			evaluation_id, attempt_id, tx_id, mission_id, tazama_evaluation_id,
			tazama_msg_id, end_to_end_id, tenant_id, policy_version, provider_name,
			verdict, tazama_status, typology_score, alert_threshold, interdiction_threshold,
			reason_codes, evidence_digest_sha256, evidence_json, latency_ms, evaluated_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20
		)
	`,
		evalUUID, rec.AttemptID, rec.TxID, rec.MissionID, tazID,
		rec.TazamaMsgID, rec.EndToEndID, tenant, rec.PolicyVersion, provName,
		mapDBRiskVerdict(rec.Verdict), rec.TazamaStatus, rec.TypologyScore, rec.AlertThreshold, rec.InterdictionThreshold,
		reasons, digestBytes, evJSON, latency, ts,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return "", ErrTazamaReplay
		}
		return "", err
	}
	return evalUUID, nil
}

// AuthorizeRiskContext attaches verified external risk evidence to AuthorizeWithRustAndRiskTx.
type AuthorizeRiskContext struct {
	RequireExternalRisk bool
	Evidence            *worker.ExternalRiskEvidence
	Record              *RiskEvaluationRecord
}

// AuthorizeWithRustAndRiskTx executes atomic authorization with Rust enforcing the final
// ALLOW/ASK_USER/BLOCK decision and persists Tazama risk evidence + replay uniqueness in one tx.
func (r *PostgresRepository) AuthorizeWithRustAndRiskTx(
	ctx context.Context,
	agentID string,
	req worker.RustAuthorizationRequest,
	riskCtx *AuthorizeRiskContext,
	now time.Time,
	evalFn func(input worker.AuthoritativeEvalInput) (*worker.AuthoritativeEvalOutput, error),
) (*AuthorizeTxResult, error) {
	return r.AuthorizeWithRustAndRiskOptionsTx(ctx, agentID, req, riskCtx, AuthorizeOptions{}, now, evalFn)
}

// AuthorizeWithRustAndRiskOptionsTx executes atomic risk-aware authorization with optional
// safe same-tx_id resumption for paused ASK_USER attempts.
func (r *PostgresRepository) AuthorizeWithRustAndRiskOptionsTx(
	ctx context.Context,
	agentID string,
	req worker.RustAuthorizationRequest,
	riskCtx *AuthorizeRiskContext,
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
		var replayedTazama bool
		if riskCtx != nil && riskCtx.Evidence != nil && riskCtx.Evidence.TazamaEvaluationID != nil && *riskCtx.Evidence.TazamaEvaluationID != "" {
			var exists int
			if qErr := tx.QueryRow(ctx, "SELECT 1 FROM risk_evaluations WHERE tazama_evaluation_id = $1 LIMIT 1", *riskCtx.Evidence.TazamaEvaluationID).Scan(&exists); qErr == nil {
				replayedTazama = true
			}
		}
		return resumeAskUserAttemptTx(ctx, tx, resumingAttemptID, agentID, req, mView, missionSnap, riskCtx, replayedTazama, ts, evalFn)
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

	// 5. Load merchant + keys + history, approval, velocity timestamps.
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

	// Check durable Tazama evaluationID replay inside locked transaction BEFORE calling Rust.
	var replayedTazama bool
	var effEvidence *worker.ExternalRiskEvidence
	var requireExt bool
	if riskCtx != nil {
		requireExt = riskCtx.RequireExternalRisk
		if riskCtx.Evidence != nil {
			evCopy := *riskCtx.Evidence
			if evCopy.TazamaEvaluationID != nil && *evCopy.TazamaEvaluationID != "" {
				var exists int
				if qErr := tx.QueryRow(ctx, "SELECT 1 FROM risk_evaluations WHERE tazama_evaluation_id = $1 LIMIT 1", *evCopy.TazamaEvaluationID).Scan(&exists); qErr == nil {
					replayedTazama = true
					evCopy.Verdict = "REPLAYED"
					detail := "Tazama evaluationID already persisted in durable risk_evaluations"
					evCopy.Detail = &detail
				}
			}
			effEvidence = &evCopy
		}
	}

	// 6. Invoke Rust deterministic authorization authority (sole final decision maker).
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

	// Persist risk_evaluations row BEFORE payment_attempts (FK direction) when not replayed.
	var riskEvalIDPtr *string
	var riskVerdictPtr *string
	if riskCtx != nil && riskCtx.Record != nil {
		rec := *riskCtx.Record
		if replayedTazama {
			rec.Verdict = "ERROR"
			rec.TazamaEvaluationID = "" // avoid unique collision on audit record of replay block
			rec.ReasonCodes = []string{"TAZAMA_REPLAYED_RESULT"}
		}
		var midPtr *string
		if mView != nil {
			mid := mView.MissionID
			midPtr = &mid
		}
		rec.MissionID = midPtr
		rec.AttemptID = nil // linked after attempt insert to respect FK
		id, rErr := insertRiskEvaluationTx(ctx, tx, rec)
		if rErr != nil {
			if errors.Is(rErr, ErrTazamaReplay) {
				// Concurrent replay race: roll back everything and fail closed!
				_ = tx.Rollback(ctx)
				reasons := []string{"RISK_EVALUATION_FAILED", "TAZAMA_REPLAYED_RESULT"}
				return &AuthorizeTxResult{
					DecisionOverride: "BLOCK",
					ReasonOverride:   reasons,
				}, nil
			}
			return nil, rErr
		}
		riskEvalIDPtr = &id
		rv := mapDBRiskVerdict(rec.Verdict)
		riskVerdictPtr = &rv
	}

	var respJSON []byte
	respJSON, _ = json.Marshal(redactPermitHMACInResponse(out.Response))

	if mView != nil {
		mVer := mView.CurrentVersion
		if out.Response.Permit != nil && out.Response.Permit.MissionVersion > 0 {
			mVer = out.Response.Permit.MissionVersion
		}
		qty := int32(out.TxQuantity)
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
				risk_verdict, risk_evaluation_id,
				response_json, created_at, updated_at
			) VALUES (
				$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$23
			)
		`,
			attemptID, req.TxID, agentID, req.IdempotencyKey, fpBytes,
			mView.MissionID, mVer, req.MerchantID, req.PayeeID, req.CheckoutHash,
			amt, qty, req.Currency, out.Response.Decision, attemptState, out.Response.ReasonCodes,
			out.AP2ClosedLeafHash, out.SellerQuoteID, quoteDigestBytes,
			riskVerdictPtr, riskEvalIDPtr, respJSON, ts,
		)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return nil, errors.New("concurrent duplicate transaction or idempotency key")
			}
			return nil, err
		}
		if riskEvalIDPtr != nil {
			if _, err := tx.Exec(ctx, "UPDATE risk_evaluations SET attempt_id = $2 WHERE evaluation_id = $1", *riskEvalIDPtr, attemptID); err != nil {
				return nil, err
			}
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
			return nil, err
		}
		if out.ApprovalConsumed && req.ApprovalToken != nil && *req.ApprovalToken != "" {
			if err := appendEvidenceEventTx(ctx, tx, attemptID, req.TxID, pID,
				"approval_consumed:"+*req.ApprovalToken, "USER_APPROVAL_CONSUMED", "GO_GATEWAY",
				ts, ts, map[string]any{
					"approval_id": *req.ApprovalToken,
				}); err != nil {
				return nil, err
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
				return nil, err
			}
		}
	}
	auditPayload := map[string]any{
		"tx_id":                  req.TxID,
		"merchant_id":            req.MerchantID,
		"amount_paise":           req.PriceBreakdown.FinalPayablePaise,
		"seller_quote_id":        out.SellerQuoteID,
		"ap2_verified":           out.Response.AP2Verified,
		"attempt_state":          attemptState,
		"permit_id":              permitIDPtr(out.Response.Permit),
		"mission_version_locked": versionPtr(mView),
	}
	if riskEvalIDPtr != nil {
		auditPayload["risk_evaluation_id"] = *riskEvalIDPtr
		auditPayload["risk_verdict"] = *riskVerdictPtr
	}
	if riskCtx != nil && riskCtx.Record != nil {
		auditPayload["policy_version"] = riskCtx.Record.PolicyVersion
		auditPayload["tazama_status"] = riskCtx.Record.TazamaStatus
		if riskCtx.Record.TazamaEvaluationID != "" && !replayedTazama {
			auditPayload["tazama_evaluation_id"] = riskCtx.Record.TazamaEvaluationID
		}
	}
	seq, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType:   "PAYMENT_AUTHORIZE_" + out.Response.Decision,
		ActorType:   "AGENT",
		ActorID:     &agentID,
		MissionID:   midPtr,
		AttemptID:   aidPtr,
		ReasonCodes: out.Response.ReasonCodes,
		Payload:     auditPayload,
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

// ── Post-payment feedback persistence ──────────────────────────────────────────────────

type RiskFeedbackRecord struct {
	AttemptID    string
	TxID         string
	PaymentStage string
	IsoTxSts     string
	TazamaMsgID  string
	EndToEndID   string
	Delivered    bool
	ErrorMessage string
	SentAt       time.Time
}

func (r *PostgresRepository) RecordRiskFeedback(ctx context.Context, rec RiskFeedbackRecord) error {
	id, err := newUUIDv4()
	if err != nil {
		return err
	}
	ts := rec.SentAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	var errMsg *string
	if rec.ErrorMessage != "" {
		s := rec.ErrorMessage
		errMsg = &s
	}
	_, err = r.pool.Exec(ctx, `
		INSERT INTO risk_feedback_events (
			feedback_id, attempt_id, tx_id, payment_stage, iso_tx_sts,
			tazama_msg_id, end_to_end_id, delivered, error_message, sent_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
	`, id, rec.AttemptID, rec.TxID, rec.PaymentStage, rec.IsoTxSts,
		rec.TazamaMsgID, rec.EndToEndID, rec.Delivered, errMsg, ts)
	return err
}

// ── Attack Arena Run Persistence ───────────────────────────────────────────────────────

type AttackArenaRunRecord struct {
	RunID             string          `json:"run_id"`
	Mode              string          `json:"mode"`
	Category          string          `json:"category,omitempty"`
	ScenarioFilter    string          `json:"scenario_filter,omitempty"`
	TotalScenarios    int             `json:"total_scenarios"`
	BlockedCount      int             `json:"blocked_count"`
	DetectedCount     int             `json:"detected_count"`
	FailedCount       int             `json:"failed_count"`
	InconclusiveCount int             `json:"inconclusive_count"`
	DurationMs        int64           `json:"duration_ms"`
	ResultsJSON       json.RawMessage `json:"results_json"`
	StartedAt         time.Time       `json:"started_at"`
	CompletedAt       time.Time       `json:"completed_at"`
}

func (r *PostgresRepository) SaveAttackArenaRun(ctx context.Context, rec AttackArenaRunRecord) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var catPtr, filPtr *string
	if rec.Category != "" {
		cat := rec.Category
		catPtr = &cat
	}
	if rec.ScenarioFilter != "" {
		f := rec.ScenarioFilter
		filPtr = &f
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO attack_arena_runs (
			run_id, mode, category, scenario_filter, total_scenarios,
			blocked_count, detected_count, failed_count, inconclusive_count,
			duration_ms, results_json, started_at, completed_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	`,
		rec.RunID, rec.Mode, catPtr, filPtr, rec.TotalScenarios,
		rec.BlockedCount, rec.DetectedCount, rec.FailedCount, rec.InconclusiveCount,
		int(rec.DurationMs), []byte(rec.ResultsJSON), rec.StartedAt.UTC(), rec.CompletedAt.UTC(),
	); err != nil {
		return err
	}
	actor := "attack-arena"
	if _, err := appendChainedAuditEventTx(ctx, tx, AuditEventInput{
		EventType: "ATTACK_ARENA_RUN_COMPLETED",
		ActorType: "SYSTEM",
		ActorID:   &actor,
		Payload: map[string]any{
			"run_id":             rec.RunID,
			"mode":               rec.Mode,
			"total_scenarios":    rec.TotalScenarios,
			"blocked_count":      rec.BlockedCount,
			"detected_count":     rec.DetectedCount,
			"failed_count":       rec.FailedCount,
			"inconclusive_count": rec.InconclusiveCount,
			"duration_ms":        rec.DurationMs,
		},
		Now: rec.CompletedAt.UTC(),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresRepository) ListAttackArenaRuns(ctx context.Context, limit int) ([]AttackArenaRunRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := r.pool.Query(ctx, `
		SELECT run_id::text, mode, COALESCE(category, ''), COALESCE(scenario_filter, ''),
		       total_scenarios, blocked_count, detected_count, failed_count, inconclusive_count,
		       duration_ms, results_json, started_at, completed_at
		FROM attack_arena_runs
		ORDER BY started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttackArenaRunRecord
	for rows.Next() {
		var rec AttackArenaRunRecord
		var raw []byte
		var dur int
		if err := rows.Scan(
			&rec.RunID, &rec.Mode, &rec.Category, &rec.ScenarioFilter,
			&rec.TotalScenarios, &rec.BlockedCount, &rec.DetectedCount, &rec.FailedCount, &rec.InconclusiveCount,
			&dur, &raw, &rec.StartedAt, &rec.CompletedAt,
		); err != nil {
			return nil, err
		}
		rec.DurationMs = int64(dur)
		rec.ResultsJSON = json.RawMessage(raw)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (r *PostgresRepository) GetAttackArenaRun(ctx context.Context, runID string) (*AttackArenaRunRecord, error) {
	var rec AttackArenaRunRecord
	var raw []byte
	var dur int
	err := r.pool.QueryRow(ctx, `
		SELECT run_id::text, mode, COALESCE(category, ''), COALESCE(scenario_filter, ''),
		       total_scenarios, blocked_count, detected_count, failed_count, inconclusive_count,
		       duration_ms, results_json, started_at, completed_at
		FROM attack_arena_runs WHERE run_id = $1
	`, runID).Scan(
		&rec.RunID, &rec.Mode, &rec.Category, &rec.ScenarioFilter,
		&rec.TotalScenarios, &rec.BlockedCount, &rec.DetectedCount, &rec.FailedCount, &rec.InconclusiveCount,
		&dur, &raw, &rec.StartedAt, &rec.CompletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get attack arena run: %w", err)
	}
	rec.DurationMs = int64(dur)
	rec.ResultsJSON = json.RawMessage(raw)
	return &rec, nil
}
