package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/audit"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/logging"
	"github.com/payguard/gateway/internal/testpg"
)

func seedAuditEvents(t *testing.T, repo *db.PostgresRepository, count int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < count; i++ {
		actor := "admin"
		mid := "MISSION_AUDIT_1"
		_, err := repo.AppendChainedAuditEventTx(ctx, db.AuditEventInput{
			EventType:   "TEST_SECURITY_EVENT",
			ActorType:   "ADMIN",
			ActorID:     &actor,
			MissionID:   &mid,
			ReasonCodes: []string{"AUTHORIZED_WITHIN_POLICY"},
			Payload:     map[string]any{"index": i, "amount_paise": (i + 1) * 1000},
			Now:         time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("append audit event %d: %v", i, err)
		}
	}
}

func TestAuditTamperingDeletionReorderingAndFullRewriteDetection(t *testing.T) {
	pg := testpg.Start(t)
	ctx := context.Background()

	repo, err := db.NewPostgresRepository(ctx, pg.AppDSN, "test-admin-token")
	if err != nil {
		t.Fatalf("NewPostgresRepository: %v", err)
	}
	defer repo.Close()

	verifierPool, err := pgxpool.New(ctx, pg.VerifierDSN)
	if err != nil {
		t.Fatalf("verifier pool: %v", err)
	}
	defer verifierPool.Close()

	adminPool, err := pgxpool.New(ctx, pg.MigratorDSN)
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer adminPool.Close()

	signer, err := audit.GenerateEphemeralCheckpointSigner("test-ckpt-v1")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cpFile := filepath.Join(t.TempDir(), "checkpoints.ndjson")
	cpStore, err := audit.NewLocalFileCheckpointStore(cpFile)
	if err != nil {
		t.Fatalf("cpStore: %v", err)
	}

	verifier := audit.NewVerifier(verifierPool, cpStore, signer.PublicKey())
	anchor := audit.NewAnchorService(verifier, signer, cpStore, time.Minute)

	seedAuditEvents(t, repo, 5)

	// Anchor independent Ed25519-signed checkpoint at seq 5.
	cp, err := anchor.AnchorNow(ctx)
	if err != nil {
		t.Fatalf("AnchorNow: %v", err)
	}
	if cp.SeqNo != 5 {
		t.Fatalf("expected checkpoint seq_no=5, got %d", cp.SeqNo)
	}

	// Clean chain + valid checkpoint must verify cleanly.
	rep, err := verifier.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify clean: %v", err)
	}
	if !rep.Valid || rep.EventsChecked != 5 || rep.CheckpointsChecked != 1 {
		t.Fatalf("expected valid report (5 events, 1 checkpoint), got %+v", rep)
	}

	// #17: Audit event modification (column edit while trigger temporarily disabled by superuser).
	if _, err := adminPool.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_immutable"); err != nil {
		t.Fatalf("disable trigger: %v", err)
	}
	if _, err := adminPool.Exec(ctx, "UPDATE audit_events SET event_type = 'TAMPERED_EVENT' WHERE seq_no = 2"); err != nil {
		t.Fatalf("tamper row: %v", err)
	}
	rep, err = verifier.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify after tamper: %v", err)
	}
	if rep.Valid {
		t.Fatalf("#17 FAIL: expected verifier to detect modified audit event")
	}
	// Restore row 2.
	if _, err := adminPool.Exec(ctx, "UPDATE audit_events SET event_type = 'TEST_SECURITY_EVENT' WHERE seq_no = 2"); err != nil {
		t.Fatalf("restore row: %v", err)
	}
	if rep, err := verifier.Verify(ctx); err != nil || !rep.Valid {
		t.Fatalf("expected restored chain valid, got err=%v rep=%+v", err, rep)
	}

	// Also verify mutating canonical_event_json or reason_codes is detected.
	if _, err := adminPool.Exec(ctx, `UPDATE audit_events SET reason_codes = ARRAY['TAMPERED'] WHERE seq_no = 3`); err != nil {
		t.Fatalf("tamper reason_codes: %v", err)
	}
	if rep, err := verifier.Verify(ctx); err != nil || rep.Valid {
		t.Fatalf("#17 FAIL: expected verifier to detect tampered reason_codes")
	}
	if _, err := adminPool.Exec(ctx, `UPDATE audit_events SET reason_codes = ARRAY['AUTHORIZED_WITHIN_POLICY'] WHERE seq_no = 3`); err != nil {
		t.Fatalf("restore reason_codes: %v", err)
	}

	// #18: Audit event deletion.
	var savedRow struct {
		eventID, eventType, actorType string
		actorID, missionID            *string
		ts                            time.Time
		canonBytes, canonJSON         []byte
		reasons                       []string
		prevHash, currHash            []byte
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT event_id::text, event_type, actor_type, actor_id, mission_id, server_timestamp,
		       canonical_event_bytes, canonical_event_json, reason_codes, prev_hash, curr_hash
		FROM audit_events WHERE seq_no = 3
	`).Scan(&savedRow.eventID, &savedRow.eventType, &savedRow.actorType, &savedRow.actorID, &savedRow.missionID, &savedRow.ts,
		&savedRow.canonBytes, &savedRow.canonJSON, &savedRow.reasons, &savedRow.prevHash, &savedRow.currHash); err != nil {
		t.Fatalf("backup row 3: %v", err)
	}
	if _, err := adminPool.Exec(ctx, "DELETE FROM audit_events WHERE seq_no = 3"); err != nil {
		t.Fatalf("delete row 3: %v", err)
	}
	if rep, err := verifier.Verify(ctx); err != nil || rep.Valid {
		t.Fatalf("#18 FAIL: expected verifier to detect deleted audit event")
	}
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO audit_events (seq_no, event_id, event_type, actor_type, actor_id, mission_id, server_timestamp, canonical_event_bytes, canonical_event_json, reason_codes, prev_hash, curr_hash)
		VALUES (3,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, savedRow.eventID, savedRow.eventType, savedRow.actorType, savedRow.actorID, savedRow.missionID, savedRow.ts,
		savedRow.canonBytes, savedRow.canonJSON, savedRow.reasons, savedRow.prevHash, savedRow.currHash); err != nil {
		t.Fatalf("restore row 3: %v", err)
	}

	// #19: Audit chain reordering (swap seq_no 2 and 3).
	if _, err := adminPool.Exec(ctx, "UPDATE audit_events SET seq_no = 999 WHERE seq_no = 2"); err != nil {
		t.Fatalf("reorder step 1: %v", err)
	}
	if _, err := adminPool.Exec(ctx, "UPDATE audit_events SET seq_no = 2 WHERE seq_no = 3"); err != nil {
		t.Fatalf("reorder step 2: %v", err)
	}
	if _, err := adminPool.Exec(ctx, "UPDATE audit_events SET seq_no = 3 WHERE seq_no = 999"); err != nil {
		t.Fatalf("reorder step 3: %v", err)
	}
	if rep, err := verifier.Verify(ctx); err != nil || rep.Valid {
		t.Fatalf("#19 FAIL: expected verifier to detect reordered audit chain")
	}

	// #20: Full database audit rewrite (internally consistent brand-new chain) WITHOUT updating independent checkpoint.
	if _, err := adminPool.Exec(ctx, "TRUNCATE TABLE audit_events"); err != nil {
		t.Fatalf("truncate audit_events: %v", err)
	}
	var zeroHash [32]byte
	if _, err := adminPool.Exec(ctx, "UPDATE audit_chain_state SET last_seq_no = 0, last_hash = $1 WHERE id = 1", zeroHash[:]); err != nil {
		t.Fatalf("reset audit_chain_state: %v", err)
	}
	if _, err := adminPool.Exec(ctx, "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_immutable"); err != nil {
		t.Fatalf("re-enable trigger: %v", err)
	}
	// Write 5 brand-new events so chain is internally valid from 1..5, head matches state,
	// yet differs from the independently anchored checkpoint!
	seedAuditEvents(t, repo, 5)

	// Without checkpoint store, internal chain looks valid.
	noCPVerifier := audit.NewVerifier(verifierPool, nil, signer.PublicKey())
	if rep, err := noCPVerifier.Verify(ctx); err != nil || !rep.Valid {
		t.Fatalf("expected rewritten chain to look internally valid without checkpoint, got err=%v rep=%+v", err, rep)
	}
	// WITH independent checkpoint, rewrite MUST be detected!
	rep, err = verifier.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify with checkpoint after rewrite: %v", err)
	}
	if rep.Valid {
		t.Fatalf("#20 FAIL: expected full DB audit rewrite to be detected via independent checkpoint")
	}
	joined := strings.Join(rep.Errors, "; ")
	if !strings.Contains(joined, "AUDIT REWRITE DETECTED") {
		t.Fatalf("expected AUDIT REWRITE DETECTED error, got: %s", joined)
	}
}

func TestHTTPCheckpointStoreSeparation(t *testing.T) {
	var mu sync.Mutex
	var saved []audit.SignedCheckpoint
	const ckptToken = "separate-checkpoint-service-token"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ckptToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			var cp audit.SignedCheckpoint
			if err := json.NewDecoder(r.Body).Decode(&cp); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			saved = append(saved, cp)
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(saved)
		}
	}))
	defer ts.Close()

	store, err := audit.NewHTTPCheckpointStore(ts.URL, ckptToken)
	if err != nil {
		t.Fatalf("NewHTTPCheckpointStore: %v", err)
	}
	signer, err := audit.GenerateEphemeralCheckpointSigner("remote-ckpt-v1")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	var h [32]byte
	h[0] = 0xAB
	cp, err := signer.Sign(10, h, 10, [32]byte{}, time.Now().UTC())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := store.Append(context.Background(), cp); err != nil {
		t.Fatalf("Append: %v", err)
	}
	list, err := store.List(context.Background())
	if err != nil || len(list) != 1 || list[0].CheckpointID != cp.CheckpointID {
		t.Fatalf("unexpected List result: err=%v list=%+v", err, list)
	}
	if err := audit.VerifyCheckpointSignature(signer.PublicKey(), list[0]); err != nil {
		t.Fatalf("VerifyCheckpointSignature: %v", err)
	}
	// Wrong token rejected.
	badStore, _ := audit.NewHTTPCheckpointStore(ts.URL, "wrong-token")
	if err := badStore.Append(context.Background(), cp); err == nil {
		t.Fatalf("expected unauthorized error with wrong checkpoint token")
	}
}

func TestSecretRedactionLogger(t *testing.T) {
	var buf bytes.Buffer
	logger := logging.NewRedactingLogger(&buf, "", 0)
	logger.Printf("Authorization: Bearer super_secret_token_xyz pg_sess_abc123 pg_agt_def456 pg_wrk_7890 hmac_tag_hex=deadbeef0123 postgres://user:myS3cr3tPW@127.0.0.1:5432/payguard")
	out := buf.String()
	for _, secret := range []string{"super_secret_token_xyz", "abc123", "def456", "7890", "deadbeef0123", "myS3cr3tPW"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked into log output: %s", secret, out)
		}
	}
	_ = crypto.CanonicalAuditEventV1Schema
}
