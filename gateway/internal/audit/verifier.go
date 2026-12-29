package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/crypto"
)

// VerificationReport summarizes the result of verifying the PostgreSQL audit hash chain
// and all independently anchored checkpoints.
type VerificationReport struct {
	Valid              bool     `json:"valid"`
	EventsChecked      int64    `json:"events_checked"`
	HeadSeqNo          int64    `json:"head_seq_no"`
	HeadHashHex        string   `json:"head_hash_hex"`
	CheckpointsChecked int      `json:"checkpoints_checked"`
	Errors             []string `json:"errors,omitempty"`
}

// Verifier inspects audit_events using a read-only PostgreSQL pool and cross-checks
// every anchored checkpoint stored independently of the database.
type Verifier struct {
	pool   *pgxpool.Pool
	store  CheckpointStore
	pubKey ed25519.PublicKey
}

func NewVerifier(pool *pgxpool.Pool, store CheckpointStore, pubKey ed25519.PublicKey) *Verifier {
	return &Verifier{
		pool:   pool,
		store:  store,
		pubKey: append(ed25519.PublicKey(nil), pubKey...),
	}
}

// GetAuditChainHead implements HeadReader directly over a read-only pool.
func (v *Verifier) GetAuditChainHead(ctx context.Context) (int64, [32]byte, error) {
	if v.pool == nil {
		return 0, [32]byte{}, errors.New("audit verifier pool is nil")
	}
	var seqNo int64
	var h []byte
	err := v.pool.QueryRow(ctx, "SELECT last_seq_no, last_hash FROM audit_chain_state WHERE id = 1").Scan(&seqNo, &h)
	if err != nil {
		return 0, [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h)
	return seqNo, out, nil
}

// Verify checks:
//  1. Strict contiguous sequence numbering 1..N (detects deletions, insertions, reordering).
//  2. prev_hash linkage starting from genesis [0;32].
//  3. Canonical re-encoding of event columns matches canonical_event_bytes (detects row tampering).
//  4. SHA256(prev_hash || canonical_event_bytes) == curr_hash (detects hash tampering).
//  5. audit_chain_state head matches actual chain head.
//  6. All independently anchored checkpoints have valid Ed25519 signatures, valid checkpoint chain
//     linkage, and match the database event hash at each checkpoint's seq_no (detects full DB rewrite).
func (v *Verifier) Verify(ctx context.Context) (*VerificationReport, error) {
	report := &VerificationReport{Valid: true}
	addErr := func(msg string) {
		report.Valid = false
		report.Errors = append(report.Errors, msg)
	}

	if v.pool == nil {
		return nil, errors.New("audit verifier pool is nil")
	}

	rows, err := v.pool.Query(ctx, `
		SELECT seq_no, event_id::text, event_type, actor_type, actor_id, mission_id,
		       attempt_id::text, server_timestamp, canonical_event_bytes, canonical_event_json,
		       reason_codes, prev_hash, curr_hash
		FROM audit_events
		ORDER BY seq_no ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var expectedSeq int64 = 1
	var prevExpected [32]byte
	hashesBySeq := make(map[int64][32]byte)

	for rows.Next() {
		var (
			seqNo       int64
			eventID     string
			eventType   string
			actorType   string
			actorID     *string
			missionID   *string
			attemptID   *string
			serverTS    time.Time
			canonBytes  []byte
			canonJSON   []byte
			reasonCodes []string
			prevHashRaw []byte
			currHashRaw []byte
		)
		if err := rows.Scan(
			&seqNo, &eventID, &eventType, &actorType, &actorID, &missionID,
			&attemptID, &serverTS, &canonBytes, &canonJSON,
			&reasonCodes, &prevHashRaw, &currHashRaw,
		); err != nil {
			return nil, err
		}

		report.EventsChecked++
		if seqNo != expectedSeq {
			addErr(fmt.Sprintf("sequence gap or reordering: expected seq_no=%d, got seq_no=%d", expectedSeq, seqNo))
			expectedSeq = seqNo
		}

		if len(prevHashRaw) != 32 || !bytes.Equal(prevHashRaw, prevExpected[:]) {
			addErr(fmt.Sprintf("prev_hash mismatch at seq_no=%d", seqNo))
		}
		if len(currHashRaw) != 32 {
			addErr(fmt.Sprintf("curr_hash invalid length at seq_no=%d", seqNo))
		} else if len(canonBytes) == 0 {
			addErr(fmt.Sprintf("missing canonical_event_bytes at seq_no=%d", seqNo))
		} else {
			// Verify canonical_event_bytes hash chain link.
			var p [32]byte
			copy(p[:], prevHashRaw)
			computed := crypto.ComputeAuditHash(p, canonBytes)
			if !bytes.Equal(computed[:], currHashRaw) {
				addErr(fmt.Sprintf("hash mismatch at seq_no=%d: SHA256(prev_hash || canonical_event_bytes) != curr_hash", seqNo))
			}

			// Re-verify column values against canonical_event_bytes to catch SQL edits of columns.
			var env crypto.CanonicalAuditEventV1
			if err := unmarshalWithNumbers(canonBytes, &env); err != nil {
				addErr(fmt.Sprintf("corrupt canonical_event_bytes JSON at seq_no=%d: %v", seqNo, err))
			} else {
				if env.SeqNo != seqNo || env.EventID != eventID || env.EventType != eventType || env.ActorType != actorType {
					addErr(fmt.Sprintf("column tampering detected against canonical_event_bytes at seq_no=%d", seqNo))
				}
				if !ptrEqual(env.ActorID, actorID) || !ptrEqual(env.MissionID, missionID) || !ptrEqual(env.AttemptID, attemptID) {
					addErr(fmt.Sprintf("reference column tampering detected at seq_no=%d", seqNo))
				}
				if env.ServerUnixNano != serverTS.UTC().UnixNano() {
					addErr(fmt.Sprintf("timestamp tampering detected at seq_no=%d", seqNo))
				}
				if !stringSliceEqual(env.ReasonCodes, reasonCodes) {
					addErr(fmt.Sprintf("reason_codes tampering detected at seq_no=%d", seqNo))
				}
				var jsonObj any
				jDec := jsonDecoder(bytes.NewReader(canonJSON))
				if err := jDec.Decode(&jsonObj); err != nil {
					addErr(fmt.Sprintf("corrupt canonical_event_json at seq_no=%d: %v", seqNo, err))
				} else if reEncoded, err := crypto.CanonicalMarshal(jsonObj); err != nil || !bytes.Equal(reEncoded, canonBytes) {
					addErr(fmt.Sprintf("canonical_event_json tampering detected at seq_no=%d", seqNo))
				}
			}

			var c [32]byte
			copy(c[:], currHashRaw)
			prevExpected = c
			hashesBySeq[seqNo] = c
		}

		expectedSeq++
		report.HeadSeqNo = seqNo
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	report.HeadHashHex = hex.EncodeToString(prevExpected[:])

	stateSeq, stateHash, err := v.GetAuditChainHead(ctx)
	if err != nil {
		addErr(fmt.Sprintf("failed to read audit_chain_state: %v", err))
	} else if stateSeq != report.HeadSeqNo || !bytes.Equal(stateHash[:], prevExpected[:]) {
		addErr(fmt.Sprintf("audit_chain_state mismatch: state=(%d,%s), events=(%d,%s)",
			stateSeq, hex.EncodeToString(stateHash[:]), report.HeadSeqNo, report.HeadHashHex))
	}

	if v.store != nil {
		checkpoints, err := v.store.List(ctx)
		if err != nil {
			addErr(fmt.Sprintf("failed to load independent checkpoints: %v", err))
		} else {
			var expectedPrevDigest [32]byte
			for idx, cp := range checkpoints {
				report.CheckpointsChecked++
				if err := VerifyCheckpointSignature(v.pubKey, cp); err != nil {
					addErr(fmt.Sprintf("checkpoint %s signature invalid: %v", cp.CheckpointID, err))
				}
				wantPrevHex := hex.EncodeToString(expectedPrevDigest[:])
				if cp.PrevCheckpointHashHex != wantPrevHex {
					addErr(fmt.Sprintf("checkpoint %s chain break at index %d: expected prev=%s got=%s",
						cp.CheckpointID, idx, wantPrevHex, cp.PrevCheckpointHashHex))
				}
				if cp.SeqNo > report.HeadSeqNo {
					addErr(fmt.Sprintf("checkpoint %s references seq_no=%d beyond current DB head=%d (possible truncation/rollback)",
						cp.CheckpointID, cp.SeqNo, report.HeadSeqNo))
				} else if cp.SeqNo == 0 {
					zeroHex := hex.EncodeToString(make([]byte, 32))
					if cp.ChainHashHex != zeroHex {
						addErr(fmt.Sprintf("genesis checkpoint %s has non-zero chain hash", cp.CheckpointID))
					}
				} else {
					dbHash, ok := hashesBySeq[cp.SeqNo]
					if !ok {
						addErr(fmt.Sprintf("checkpoint %s references missing seq_no=%d (deleted event)", cp.CheckpointID, cp.SeqNo))
					} else if hex.EncodeToString(dbHash[:]) != cp.ChainHashHex {
						addErr(fmt.Sprintf("AUDIT REWRITE DETECTED: checkpoint %s seq_no=%d expected hash=%s, DB has=%s",
							cp.CheckpointID, cp.SeqNo, cp.ChainHashHex, hex.EncodeToString(dbHash[:])))
					}
				}
				if d, err := cp.CheckpointDigest(); err == nil {
					expectedPrevDigest = d
				}
			}
		}
	}

	return report, nil
}

func ptrEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func unmarshalWithNumbers(raw []byte, dst *crypto.CanonicalAuditEventV1) error {
	var dec = bytes.NewReader(raw)
	j := jsonDecoder(dec)
	return j.Decode(dst)
}
