package evidence_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/evidence"
)

func TestRFC8785CrossCheckWithRust(t *testing.T) {
	// Same UTF-16 ordering vector tested in crates/payguard-core/tests/vpeb_tests.rs
	raw := []byte("{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\\u0080\":\"Control\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"\\ud83d\\ude00\":\"Emoji\",\"b\":\"Latin b\"}")
	canon, err := evidence.RFC8785MarshalRaw(raw)
	if err != nil {
		t.Fatalf("RFC8785MarshalRaw: %v", err)
	}
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"b\":\"Latin b\",\"\u0080\":\"Control\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	if string(canon) != want {
		t.Fatalf("RFC8785 mismatch:\n got: %q\nwant: %q", string(canon), want)
	}
	if _, err := evidence.RFC8785Marshal(map[string]any{"bad": 1.25}); !errors.Is(err, evidence.ErrFloatingPointForbidden) {
		t.Fatalf("expected ErrFloatingPointForbidden, got %v", err)
	}
}

func makeSampleSnapshotJSON(t *testing.T, txID string, permitID string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schema_version":               evidence.SchemaVersion,
		"evaluated_at":                 "2026-12-30T00:00:00Z",
		"request_fingerprint_sha256":   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"idempotency_key":              "IDEM_" + txID,
		"tx_id":                        txID,
		"claimed_agent_id":             "AGENT_001",
		"authenticated_agent_id":       "AGENT_001",
		"checkout_hash":                "chk_" + txID,
		"tx_quantity":                  1,
		"mission_snapshot": map[string]any{
			"present":                       true,
			"mission_id":                    "MIS_1",
			"mission_version":               1,
			"policy_snapshot_digest_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"currency":                      "INR",
			"max_item_price_paise":          100000,
			"max_total_expenditure_paise":   200000,
			"spent_paise_at_authorization":  0,
			"held_paise_at_authorization":   0,
		},
		"merchant_snapshot": map[string]any{
			"merchant_id":         "MER_1",
			"checkout_domain":     "shop.example",
			"payee_id":            "PAYEE_1",
			"verification_status": "VERIFIED",
			"key_references":      []any{},
		},
		"ap2_evidence": map[string]any{
			"present":                  false,
			"protocol":                 "AP2",
			"spec_version":             evidence.AP2SpecVersion,
			"spec_commit":              evidence.AP2SpecCommit,
			"adapter_contract_version": evidence.AP2ContractVersion,
			"verification_status":      "NOT_PRESENT",
			"verification_error_codes": []string{},
			"trust_anchors":            []any{},
			"artifacts":                []any{},
		},
		"policy_evaluation": map[string]any{
			"ruleset_version": evidence.PolicyRulesetVersion,
			"engine_decision": "ALLOW",
			"reason_codes":    []string{"AUTHORIZED_WITHIN_POLICY"},
			"short_circuited": false,
			"rules":           []any{},
		},
		"price_evidence": map[string]any{
			"currency":                       "INR",
			"original_quoted_amount_minor":   50000,
			"merchant_checkout_amount_minor": 50000,
			"difference_minor":               0,
			"breakdown_valid":                true,
			"has_undisclosed_fees":           false,
			"line_items":                     []any{},
			"price_breakdown":                nil,
		},
		"user_decision": map[string]any{
			"approval_required":  false,
			"available_options":  []string{},
			"consent_proof_note": evidence.DefaultConsentNote,
		},
		"permit_summary": map[string]any{
			"permit_id":               permitID,
			"mission_version":         1,
			"mission_digest_hex":      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"authorized_amount_paise": 50000,
			"currency":                "INR",
			"checkout_hash":           "chk_" + txID,
			"issued_at":               "2026-12-30T00:00:00Z",
			"expires_at":              "2026-12-30T00:05:00Z",
			"signing_key_id":          "permit-k1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBundleIntegrityTamperingAndSigning(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	pid := "PMT_TEST_1"
	ev1 := evidence.LifecycleEvent{
		EventID:        "evt-1",
		PermitID:       &pid,
		TxID:           "TX_1",
		SequenceNumber: 1,
		EventType:      "AUTHORIZATION_EVALUATED",
		OccurredAt:     now.Format(time.RFC3339),
		RecordedAt:     now.Format(time.RFC3339),
		EventSource:    "RUST_CORE",
		Payload:        map[string]any{"decision": "ALLOW"},
		PrevEventHash:  evidence.GenesisEventHashHex,
	}
	_, h1, err := evidence.ComputeEventHash(ev1)
	if err != nil {
		t.Fatal(err)
	}
	ev1.EventHash = h1

	ev2 := evidence.LifecycleEvent{
		EventID:        "evt-2",
		PermitID:       &pid,
		TxID:           "TX_1",
		SequenceNumber: 2,
		EventType:      "CAPTURED",
		OccurredAt:     now.Add(time.Second).Format(time.RFC3339),
		RecordedAt:     now.Add(time.Second).Format(time.RFC3339),
		EventSource:    "PROVIDER",
		Payload:        map[string]any{"attempt_state": "SUCCEEDED", "permit_state": "CAPTURED"},
		PrevEventHash:  h1,
	}
	_, h2, err := evidence.ComputeEventHash(ev2)
	if err != nil {
		t.Fatal(err)
	}
	ev2.EventHash = h2

	payload, err := evidence.BuildEvidencePayload(evidence.AttemptStateMeta{
		BundleID:        "VPEB_1",
		AttemptID:       "att-1",
		TxID:            "TX_1",
		PermitID:        &pid,
		OwnerUserID:     "user-1",
		MissionID:       "MIS_1",
		MissionVersion:  1,
		AgentID:         "AGENT_001",
		MerchantID:      "MER_1",
		PayeeID:         "PAYEE_1",
		Currency:        "INR",
		AmountMinor:     50000,
		Quantity:        1,
		Decision:        "ALLOW",
		AttemptState:    "SUCCEEDED",
		CheckoutHash:    "chk_TX_1",
		CreatedAt:       now,
		UpdatedAt:       now.Add(time.Second),
		RustSnapshotRaw: makeSampleSnapshotJSON(t, "TX_1", pid),
		Events:          []evidence.LifecycleEvent{ev1, ev2},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unsigned HASH_ONLY bundle
	bundle, err := evidence.BuildAndSealBundle(payload, "VPEB_1", now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Integrity.SigningStatus != evidence.SigningStatusHashOnly {
		t.Fatalf("expected HASH_ONLY, got %s", bundle.Integrity.SigningStatus)
	}
	raw, _ := json.Marshal(bundle)
	rep, err := evidence.VerifyBundle(raw, nil)
	if err != nil || !rep.Valid || rep.SignatureValid {
		t.Fatalf("unexpected unsigned verify report: %+v err=%v", rep, err)
	}

	// Signed ED25519_SIGNED bundle
	seedHex := hex.EncodeToString(make([]byte, 32))
	sum := sha256.Sum256([]byte("test-evidence-signer-seed"))
	_ = seedHex
	signer, err := evidence.ParseEvidenceSigner("ev-key-1:" + hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := evidence.BuildAndSealBundle(payload, "VPEB_1_SIG", now, signer)
	if err != nil {
		t.Fatal(err)
	}
	signedRaw, _ := json.Marshal(signed)
	repSig, err := evidence.VerifyBundle(signedRaw, signer.PublicKey())
	if err != nil || !repSig.Valid || !repSig.SignatureValid {
		t.Fatalf("expected valid signed bundle: %+v err=%v", repSig, err)
	}

	// Wrong trusted key fails verification
	otherPub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	repWrong, _ := evidence.VerifyBundle(signedRaw, otherPub)
	if repWrong.Valid {
		t.Fatalf("expected wrong trusted key to fail verification")
	}

	// Broken chain detected
	payload.ProviderLifecycle.Events = []evidence.LifecycleEvent{ev2, ev1}
	if _, err := evidence.BuildAndSealBundle(payload, "VPEB_BAD_CHAIN", now, nil); !errors.Is(err, evidence.ErrIntegrityCorrupted) {
		t.Fatalf("expected ErrIntegrityCorrupted for reordered events, got %v", err)
	}
}

func TestFileJournalPersistenceDedupConcurrencyAndCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit", "payguard_evidence.ndjson")
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)

	j, err := evidence.OpenFileJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	pid := "PMT_J1"
	if err := j.SaveSnapshot(evidence.JournalSnapshotRecord{
		BundleID:             "VPEB_J1",
		AttemptID:            "att-j1",
		TxID:                 "TX_J1",
		PermitID:             &pid,
		OwnerUserID:          "user-1",
		MissionID:            "MIS_1",
		MissionVersion:       1,
		AgentID:              "AGENT_001",
		MerchantID:           "MER_1",
		PayeeID:              "PAYEE_1",
		Currency:             "INR",
		AmountMinor:          50000,
		Quantity:             1,
		Decision:             "ALLOW",
		AttemptState:         "HELD",
		CheckoutHash:         "chk_J1",
		AgentAuthorityActive: true,
		RustSnapshotRaw:      makeSampleSnapshotJSON(t, "TX_J1", pid),
		CreatedAt:            now,
	}); err != nil {
		t.Fatal(err)
	}

	// Duplicate event delivery must not create duplicate records
	_, ins1, err := j.AppendEvent("att-j1", "TX_J1", &pid, "auth:1", "e1", "AUTHORIZATION_EVALUATED", "RUST_CORE", now, now, map[string]any{"decision": "ALLOW"})
	if err != nil || !ins1 {
		t.Fatalf("expected first event insert, ins=%v err=%v", ins1, err)
	}
	_, ins2, err := j.AppendEvent("att-j1", "TX_J1", &pid, "auth:1", "e1-dup", "AUTHORIZATION_EVALUATED", "RUST_CORE", now, now, map[string]any{"decision": "ALLOW"})
	if err != nil || ins2 {
		t.Fatalf("expected duplicate dedup skip, ins=%v err=%v", ins2, err)
	}

	// Concurrent appends maintain strict sequence continuity
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, e := j.AppendEvent(
				"att-j1", "TX_J1", &pid,
				fmt.Sprintf("ev:%d", idx),
				fmt.Sprintf("eid-%d", idx),
				"LIFECYCLE_PING", "GO_GATEWAY",
				now.Add(time.Duration(idx+1)*time.Second), now,
				map[string]any{"idx": idx},
			)
			if e != nil {
				t.Errorf("concurrent AppendEvent failed: %v", e)
			}
		}(i)
	}
	wg.Wait()

	// Restart reload verifies chain & preserves all 9 unique events
	j2, err := evidence.OpenFileJournalStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	meta, ok, err := j2.GetByPermitOrTx(pid)
	if err != nil || !ok {
		t.Fatalf("GetByPermitOrTx failed: ok=%v err=%v", ok, err)
	}
	if len(meta.Events) != 9 {
		t.Fatalf("expected 9 unique events after restart, got %d", len(meta.Events))
	}

	// Interrupted/truncated trailing write is detected explicitly
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"record_type":"EVENT","partial":`)
	_ = f.Close()
	if _, err := evidence.OpenFileJournalStore(path); !errors.Is(err, evidence.ErrTruncatedRecord) {
		t.Fatalf("expected ErrTruncatedRecord on interrupted write, got %v", err)
	}

	// Corrupt mid-file record is detected explicitly
	badPath := filepath.Join(dir, "corrupt.ndjson")
	_ = os.WriteFile(badPath, []byte("{\"record_type\":\"SNAPSHOT\",\"record_sha256\":\"0000\",\"data\":{}}\n"), 0o600)
	if _, err := evidence.OpenFileJournalStore(badPath); !errors.Is(err, evidence.ErrIntegrityCorrupted) {
		t.Fatalf("expected ErrIntegrityCorrupted on tampered checksum, got %v", err)
	}

	// Write failure (path points to an existing directory) is propagated explicitly
	roPath := filepath.Join(dir, "is_a_dir")
	_ = os.MkdirAll(roPath, 0o700)
	if _, err := evidence.OpenFileJournalStore(roPath); err == nil {
		t.Fatalf("expected error opening directory as journal file")
	}
}
