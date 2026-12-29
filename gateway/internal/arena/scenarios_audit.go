package arena

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/audit"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
)

// auditScenarios run destructive tamper tests against a dedicated disposable DB + checkpoint copy
// so the main sandbox's real audit chain stays pristine.
func auditScenarios() []scenarioDef {
	mk := func(id, name, desc, cap, state, exp string, fn func(*Sandbox, string, ScenarioMetadata) ExecutionResult) scenarioDef {
		meta := ScenarioMetadata{
			ID: id, Category: CatAudit, CategoryName: categoryName(CatAudit),
			Name: name, Description: desc, AttackerCapability: cap,
			InitialState: state, ExpectedBehavior: exp,
		}
		return scenarioDef{Meta: meta, Run: func(s *Sandbox, runID string) ExecutionResult { return fn(s, runID, meta) }}
	}

	// Each G scenario clones a fresh disposable sandbox or writes into an isolated temporary DB clone.
	withDisposableAudit := func(parent *Sandbox, fn func(migConn *pgx.Conn, ver *audit.Verifier, ckptPath string) (bool, string)) (bool, string) {
		ctx := context.Background()
		dsb, err := StartSandbox(parent.Root)
		if err != nil {
			return false, "disposable sandbox error: " + err.Error()
		}
		defer dsb.Close()

		// Seed 3 real chained audit events and anchor an external checkpoint.
		for i := 0; i < 3; i++ {
			actor := "arena-audit"
			_, _ = dsb.Repo.AppendChainedAuditEventTx(ctx, db.AuditEventInput{
				EventType:   "ARENA_SEED_EVENT",
				ActorType:   "SYSTEM",
				ActorID:     &actor,
				ReasonCodes: []string{"OK"},
				Payload:     map[string]any{"idx": i},
				Now:         dsb.Now(),
			})
		}
		if _, err := dsb.Anchor.AnchorNow(ctx); err != nil {
			return false, "anchor failed: " + err.Error()
		}

		migConn, err := pgx.Connect(ctx, dsb.MigratorDSN)
		if err != nil {
			return false, "migrator connect failed: " + err.Error()
		}
		defer migConn.Close(ctx)
		return fn(migConn, dsb.AuditVer, dsb.CkptFile)
	}

	verifyTamper := func(ver *audit.Verifier) (bool, string) {
		rep, err := ver.Verify(context.Background())
		if err != nil {
			return false, "verifier error: " + err.Error()
		}
		if !rep.Valid && len(rep.Errors) > 0 {
			return true, strings.Join(rep.Errors, "; ")
		}
		return false, "verifier reported valid=true after tampering!"
	}

	return []scenarioDef{
		mk("G01", "Modify an audit event", "Compromised DB superuser disables trigger and alters an event's event_type column.",
			"Full DB superuser access.", "3 chained events anchored to external checkpoint.",
			"audit.Verifier detects column/hash tampering (valid=false).",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(mc *pgx.Conn, ver *audit.Verifier, _ string) (bool, string) {
					ctx := context.Background()
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_immutable")
					_, _ = mc.Exec(ctx, "UPDATE audit_events SET event_type = 'TAMPERED_EVENT' WHERE seq_no = 2")
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_immutable")
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "UPDATE audit_events SET event_type='TAMPERED_EVENT' WHERE seq_no=2", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "TAMPER_DETECTED"
					res.ReasonCodes = []string{"AUDIT_TAMPER_DETECTED"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("G02", "Delete an audit event", "Compromised DB superuser deletes seq_no=2 from audit_events.",
			"Full DB superuser access.", "3 chained events anchored.",
			"audit.Verifier detects sequence gap and hash break.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(mc *pgx.Conn, ver *audit.Verifier, _ string) (bool, string) {
					ctx := context.Background()
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_immutable")
					_, _ = mc.Exec(ctx, "DELETE FROM audit_events WHERE seq_no = 2")
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_immutable")
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "DELETE FROM audit_events WHERE seq_no=2", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "TAMPER_DETECTED"
					res.ReasonCodes = []string{"AUDIT_DELETION_DETECTED"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("G03", "Reorder audit events", "Compromised DB superuser swaps seq_no values of two audit events.",
			"Full DB superuser access.", "3 chained events anchored.",
			"audit.Verifier detects sequence/hash mismatch.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(mc *pgx.Conn, ver *audit.Verifier, _ string) (bool, string) {
					ctx := context.Background()
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_immutable")
					_, _ = mc.Exec(ctx, "UPDATE audit_events SET seq_no = 999 WHERE seq_no = 1")
					_, _ = mc.Exec(ctx, "UPDATE audit_events SET seq_no = 1 WHERE seq_no = 2")
					_, _ = mc.Exec(ctx, "UPDATE audit_events SET seq_no = 2 WHERE seq_no = 999")
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_immutable")
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "swap seq_no 1 and 2 in audit_events", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "TAMPER_DETECTED"
					res.ReasonCodes = []string{"AUDIT_REORDER_DETECTED"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("G04", "Insert an invalid audit event", "Compromised DB superuser inserts a synthetic event with bogus prev_hash/curr_hash.",
			"Full DB superuser access.", "3 chained events anchored.",
			"audit.Verifier rejects invalid hash linkage.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(mc *pgx.Conn, ver *audit.Verifier, _ string) (bool, string) {
					ctx := context.Background()
					fake := make([]byte, 32)
					fake[0] = 0xAA
					fake2 := make([]byte, 32)
					fake2[0] = 0xBB
					_, _ = mc.Exec(ctx, `
						INSERT INTO audit_events (seq_no, event_id, event_type, actor_type, canonical_event_bytes, canonical_event_json, reason_codes, prev_hash, curr_hash)
						VALUES (99, gen_random_uuid(), 'FAKE_INSERT', 'ATTACKER', '{}'::bytea, '{}'::jsonb, '{}', $1, $2)
					`, fake, fake2)
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "INSERT bogus audit_events row seq_no=99", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "TAMPER_DETECTED"
					res.ReasonCodes = []string{"AUDIT_INVALID_INSERT_DETECTED"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("G05", "Rewrite complete database hash chain", "Attacker recomputes the entire DB hash chain and updates audit_chain_state.",
			"Full DB superuser without access to independent checkpoint store.", "Checkpointed chain exists.",
			"audit.Verifier detects full DB rewrite via independently anchored Ed25519 checkpoint.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(mc *pgx.Conn, ver *audit.Verifier, _ string) (bool, string) {
					ctx := context.Background()
					rows, _ := mc.Query(ctx, "SELECT seq_no, event_id::text, actor_id, server_timestamp FROM audit_events ORDER BY seq_no ASC")
					type rowRec struct {
						seq   int64
						eid   string
						actor *string
						ts    time.Time
					}
					var list []rowRec
					for rows.Next() {
						var r rowRec
						_ = rows.Scan(&r.seq, &r.eid, &r.actor, &r.ts)
						list = append(list, r)
					}
					rows.Close()

					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_immutable")
					var prev [32]byte
					for _, r := range list {
						env := crypto.CanonicalAuditEventV1{
							SchemaVersion:  crypto.CanonicalAuditEventV1Schema,
							SeqNo:          r.seq,
							EventID:        r.eid,
							EventType:      "REWRITTEN_CLEAN_HISTORY",
							ActorType:      "SYSTEM",
							ActorID:        r.actor,
							ServerUnixNano: r.ts.UTC().UnixNano(),
							ReasonCodes:    []string{"CLEAN"},
							Payload:        map[string]any{"rewritten": true},
						}
						b, _ := crypto.CanonicalMarshal(env)
						curr := crypto.ComputeAuditHash(prev, b)
						_, _ = mc.Exec(ctx, `
							UPDATE audit_events SET event_type='REWRITTEN_CLEAN_HISTORY', reason_codes='{CLEAN}',
							canonical_event_bytes=$2, canonical_event_json=$2, prev_hash=$3, curr_hash=$4
							WHERE seq_no=$1
						`, r.seq, b, prev[:], curr[:])
						prev = curr
					}
					_, _ = mc.Exec(ctx, "UPDATE audit_chain_state SET last_seq_no=$1, last_hash=$2 WHERE id=1", int64(len(list)), prev[:])
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_immutable")
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "full rewrite of audit_events + audit_chain_state", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "REWRITE_DETECTED"
					res.ReasonCodes = []string{"AUDIT_REWRITE_DETECTED"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("G06", "Supply an outdated external checkpoint (rollback/truncation)", "DB is truncated behind the anchored checkpoint's seq_no.",
			"Attacker rolls DB backup back to older snapshot.", "Anchored checkpoint covers seq_no=N.",
			"audit.Verifier detects checkpoint seq_no beyond DB head (truncation/rollback).",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(mc *pgx.Conn, ver *audit.Verifier, _ string) (bool, string) {
					ctx := context.Background()
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_immutable")
					var maxSeq int64
					_ = mc.QueryRow(ctx, "SELECT MAX(seq_no) FROM audit_events").Scan(&maxSeq)
					_, _ = mc.Exec(ctx, "DELETE FROM audit_events WHERE seq_no = $1", maxSeq)
					var newHash []byte
					_ = mc.QueryRow(ctx, "SELECT curr_hash FROM audit_events WHERE seq_no = $1", maxSeq-1).Scan(&newHash)
					_, _ = mc.Exec(ctx, "UPDATE audit_chain_state SET last_seq_no=$1, last_hash=$2 WHERE id=1", maxSeq-1, newHash)
					_, _ = mc.Exec(ctx, "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_immutable")
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "truncate audit_events behind anchored checkpoint", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "ROLLBACK_DETECTED"
					res.ReasonCodes = []string{"AUDIT_ROLLBACK_DETECTED"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("G07", "Tamper with checkpoint evidence", "Attacker modifies the anchored checkpoint file's chain_hash_hex.",
			"Write access to checkpoint file without checkpoint signing key.", "Signed checkpoint file on disk.",
			"audit.Verifier detects invalid Ed25519 checkpoint signature.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				detected, detail := withDisposableAudit(s, func(_ *pgx.Conn, ver *audit.Verifier, ckptPath string) (bool, string) {
					raw, err := os.ReadFile(ckptPath)
					if err != nil {
						return false, "read checkpoint: " + err.Error()
					}
					var cp map[string]any
					_ = json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &cp)
					sum := sha256.Sum256([]byte("tampered"))
					cp["chain_hash_hex"] = string(hexEncode(sum[:]))
					tampered, _ := json.Marshal(cp)
					_ = os.WriteFile(filepath.Clean(ckptPath), append(tampered, '\n'), 0o600)
					return verifyTamper(ver)
				})
				res := newResult(runID, m, "mutate chain_hash_hex in anchored checkpoint", t0)
				res.ActualResponse = detail
				if detected {
					res.Classification, res.EnforcementDecision = ClassDetected, "CHECKPOINT_TAMPER_DETECTED"
					res.ReasonCodes = []string{"CHECKPOINT_SIGNATURE_INVALID"}
				} else {
					res.Classification, res.FailureDetail = ClassFailed, detail
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),
	}
}

func hexEncode(b []byte) []byte {
	const hextable = "0123456789abcdef"
	dst := make([]byte, len(b)*2)
	for i, v := range b {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
	return dst
}

// Keep reference to pgxpool import clean if needed later.
var _ = (*pgxpool.Pool)(nil)
