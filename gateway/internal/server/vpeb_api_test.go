package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
	pgwebauthn "github.com/payguard/gateway/internal/webauthn"
)

func createTestSessionToken(t *testing.T, store auth.Backend, username, displayName string, now time.Time) (userID, token string) {
	t.Helper()
	ctx := context.Background()
	u, err := store.CreateOrGetUserForRegistration(ctx, username, displayName, now)
	if err != nil {
		t.Fatalf("CreateOrGetUserForRegistration: %v", err)
	}
	rawTok := make([]byte, 32)
	_, _ = rand.Read(rawTok)
	token = "pgs_" + hex.EncodeToString(rawTok)
	hash := sha256.Sum256([]byte(token))
	sessIDBytes := make([]byte, 16)
	_, _ = rand.Read(sessIDBytes)
	sessID := hex.EncodeToString(sessIDBytes[:4]) + "-" + hex.EncodeToString(sessIDBytes[4:6]) + "-4" + hex.EncodeToString(sessIDBytes[6:8])[1:] + "-8" + hex.EncodeToString(sessIDBytes[8:10])[1:] + "-" + hex.EncodeToString(sessIDBytes[10:16])
	if _, err := store.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:  sessID,
		UserID:     u.ID,
		TokenHash:  hash,
		AuthMethod: "WEBAUTHN_PASSKEY",
		CreatedAt:  now,
		ExpiresAt:  now.Add(15 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	return u.ID, token
}

func makeVPEBTestSnapshot(txID, permitID, missionID, decision string, amount uint64, withAP2Receipt bool) json.RawMessage {
	artifacts := []any{}
	ap2Present := false
	if withAP2Receipt {
		ap2Present = true
		artContent := "eyJhbGciOiJFUzI1NiJ9.e30.sig"
		sum := sha256.Sum256([]byte(artContent))
		artifacts = append(artifacts, map[string]any{
			"role":                "MERCHANT_CHECKOUT_JWT",
			"media_type":          "application/jwt",
			"serialization":       "COMPACT_JWS",
			"original_content":    artContent,
			"disclosures":         []string{},
			"sha256_hex":          hex.EncodeToString(sum[:]),
			"sha256_b64url":       "uU0nuZNNPgilLlLX2n2r-sSE7-N6U4DukIj3rOLvzek",
			"verification_result": "VERIFIED",
			"verified_at":         "2026-12-30T00:00:00Z",
		})
	}
	raw, _ := json.Marshal(map[string]any{
		"schema_version":             evidence.SchemaVersion,
		"evaluated_at":               "2026-12-30T00:00:00Z",
		"request_fingerprint_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"idempotency_key":            "IDEM_" + txID,
		"tx_id":                      txID,
		"claimed_agent_id":           "AGENT_001",
		"authenticated_agent_id":     "AGENT_001",
		"checkout_hash":              "chk_" + txID,
		"tx_quantity":                1,
		"mission_snapshot": map[string]any{
			"present":                       true,
			"mission_id":                    missionID,
			"mission_version":               1,
			"policy_snapshot_digest_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"currency":                      "INR",
			"max_item_price_paise":          100000,
			"max_total_expenditure_paise":   500000,
			"spent_paise_at_authorization":  0,
			"held_paise_at_authorization":   0,
		},
		"merchant_snapshot": map[string]any{
			"merchant_id":         "MER_AMAZON",
			"checkout_domain":     "amazon.in",
			"payee_id":            "PAYEE_AMAZON",
			"verification_status": "VERIFIED",
			"key_references":      []any{},
		},
		"ap2_evidence": map[string]any{
			"present":                  ap2Present,
			"protocol":                 "AP2",
			"spec_version":             evidence.AP2SpecVersion,
			"spec_commit":              evidence.AP2SpecCommit,
			"adapter_contract_version": evidence.AP2ContractVersion,
			"verification_status":      map[bool]string{true: "VERIFIED", false: "NOT_PRESENT"}[ap2Present],
			"verification_error_codes": []string{},
			"trust_anchors":            []any{},
			"artifacts":                artifacts,
		},
		"policy_evaluation": map[string]any{
			"ruleset_version": evidence.PolicyRulesetVersion,
			"engine_decision": decision,
			"reason_codes":    []string{},
			"short_circuited": false,
			"rules":           []any{},
		},
		"price_evidence": map[string]any{
			"currency":                       "INR",
			"original_quoted_amount_minor":   amount,
			"merchant_checkout_amount_minor": amount,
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
	})
	return raw
}

func TestVPEBEvidenceAPIAuthOwnershipFormatsAndPartial(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	store, err := auth.NewStore(testAdminToken)
	if err != nil {
		t.Fatal(err)
	}
	user1ID, user1Tok := createTestSessionToken(t, store, "alice", "Alice", now)
	user2ID, user2Tok := createTestSessionToken(t, store, "bob", "Bob", now)

	jPath := filepath.Join(t.TempDir(), "audit", "payguard_evidence.ndjson")
	journal, err := evidence.OpenFileJournalStore(jPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Alice — complete blocked transaction (no permit)
	if err := journal.SaveSnapshot(evidence.JournalSnapshotRecord{
		BundleID:        "VPEB_BLK_1",
		AttemptID:       "att-blk-1",
		TxID:            "TX_BLK_1",
		OwnerUserID:     user1ID,
		MissionID:       "MIS_1",
		MissionVersion:  1,
		AgentID:         "AGENT_001",
		MerchantID:      "MER_AMAZON",
		PayeeID:         "PAYEE_AMAZON",
		Currency:        "INR",
		AmountMinor:     25000,
		Quantity:        1,
		Decision:        "BLOCK",
		AttemptState:    "BLOCKED",
		CheckoutHash:    "chk_blk_1",
		RustSnapshotRaw: makeVPEBTestSnapshot("TX_BLK_1", "", "MIS_1", "BLOCK", 25000, false),
		CreatedAt:       now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := journal.AppendEvent("att-blk-1", "TX_BLK_1", nil, "auth:blk", "e-blk-1", "AUTHORIZATION_EVALUATED", "RUST_CORE", now, now, map[string]any{"decision": "BLOCK", "attempt_state": "BLOCKED"}); err != nil {
		t.Fatal(err)
	}

	// 2. Alice — captured transaction with AP2 mandate missing receipt (PARTIAL!)
	pid1 := "PMT_ALICE_1"
	if err := journal.SaveSnapshot(evidence.JournalSnapshotRecord{
		BundleID:        "VPEB_CAP_1",
		AttemptID:       "att-cap-1",
		TxID:            "TX_CAP_1",
		PermitID:        &pid1,
		OwnerUserID:     user1ID,
		MissionID:       "MIS_1",
		MissionVersion:  1,
		AgentID:         "AGENT_001",
		MerchantID:      "MER_AMAZON",
		PayeeID:         "PAYEE_AMAZON",
		Currency:        "INR",
		AmountMinor:     64000,
		Quantity:        1,
		Decision:        "ALLOW",
		AttemptState:    "SUCCEEDED",
		CheckoutHash:    "chk_cap_1",
		RustSnapshotRaw: makeVPEBTestSnapshot("TX_CAP_1", pid1, "MIS_1", "ALLOW", 64000, false),
		CreatedAt:       now.Add(1 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Inject a snapshot that has AP2 present without receipt to verify PARTIAL
	pidPart := "PMT_PARTIAL_1"
	snapPartial := makeVPEBTestSnapshot("TX_PARTIAL_1", pidPart, "MIS_1", "ALLOW", 50000, true)
	// Fix sha256_b64url to exact hash of "eyJhbGciOiJFUzI1NiJ9.e30.sig"
	var m map[string]any
	_ = json.Unmarshal(snapPartial, &m)
	artMap := m["ap2_evidence"].(map[string]any)["artifacts"].([]any)[0].(map[string]any)
	rawArt := artMap["original_content"].(string)
	h := sha256.Sum256([]byte(rawArt))
	artMap["sha256_hex"] = hex.EncodeToString(h[:])
	artMap["sha256_b64url"] = base64URLNoPad(h[:])
	fixedPartial, _ := json.Marshal(m)
	if err := journal.SaveSnapshot(evidence.JournalSnapshotRecord{
		BundleID:        "VPEB_PART_1",
		AttemptID:       "att-part-1",
		TxID:            "TX_PARTIAL_1",
		PermitID:        &pidPart,
		OwnerUserID:     user1ID,
		MissionID:       "MIS_1",
		MissionVersion:  1,
		AgentID:         "AGENT_001",
		MerchantID:      "MER_AMAZON",
		PayeeID:         "PAYEE_AMAZON",
		Currency:        "INR",
		AmountMinor:     50000,
		Quantity:        1,
		Decision:        "ALLOW",
		AttemptState:    "SUCCEEDED",
		CheckoutHash:    "chk_part_1",
		RustSnapshotRaw: fixedPartial,
		CreatedAt:       now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	_, _, _ = journal.AppendEvent("att-cap-1", "TX_CAP_1", &pid1, "ev:1", "e-c1", "AUTHORIZATION_EVALUATED", "RUST_CORE", now, now, map[string]any{"decision": "ALLOW"})
	_, _, _ = journal.AppendEvent("att-part-1", "TX_PARTIAL_1", &pidPart, "ev:p1", "e-p1", "CAPTURED", "PROVIDER", now, now, map[string]any{"attempt_state": "SUCCEEDED", "permit_state": "CAPTURED"})

	// 3. Bob — another user's permit
	pidBob := "PMT_BOB_1"
	_ = journal.SaveSnapshot(evidence.JournalSnapshotRecord{
		BundleID:        "VPEB_BOB_1",
		AttemptID:       "att-bob-1",
		TxID:            "TX_BOB_1",
		PermitID:        &pidBob,
		OwnerUserID:     user2ID,
		MissionID:       "MIS_BOB",
		MissionVersion:  1,
		AgentID:         "AGENT_002",
		MerchantID:      "MER_AMAZON",
		PayeeID:         "PAYEE_AMAZON",
		Currency:        "INR",
		AmountMinor:     10000,
		Quantity:        1,
		Decision:        "ALLOW",
		AttemptState:    "SUCCEEDED",
		CheckoutHash:    "chk_bob_1",
		RustSnapshotRaw: makeVPEBTestSnapshot("TX_BOB_1", pidBob, "MIS_BOB", "ALLOW", 10000, false),
		CreatedAt:       now,
	})

	km := makeTestKM(t)
	waSvc, err := pgwebauthn.NewService(pgwebauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "PAYGUARD",
		RPOrigins:     []string{"http://localhost:5173"},
		SessionTTL:    10 * time.Minute,
		ChallengeTTL:  3 * time.Minute,
	}, store, km)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.NewWithOptions(store, nil, nil, server.Options{
		KeyManager:      km,
		WebAuthn:        waSvc,
		EvidenceJournal: journal,
		NowFunc:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doGet := func(path, bearer string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		return resp
	}

	// Unauthenticated -> 401
	if r := doGet("/v1/permits/"+pid1+"/evidence", ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", r.StatusCode)
	}

	// Admin token rejected on user-scoped evidence endpoint -> 403
	if r := doGet("/v1/permits/"+pid1+"/evidence", testAdminToken); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for admin token, got %d", r.StatusCode)
	}

	// Cross-user access -> 403
	if r := doGet("/v1/permits/"+pidBob+"/evidence", user1Tok); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user access, got %d", r.StatusCode)
	}
	if r := doGet("/v1/permits/"+pid1+"/evidence", user2Tok); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Bob accessing Alice permit, got %d", r.StatusCode)
	}

	// Single JSON export (blocked transaction with COMPLETE evidence)
	rBlk := doGet("/v1/payments/TX_BLK_1/evidence", user1Tok)
	defer rBlk.Body.Close()
	if rBlk.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for TX_BLK_1, got %d", rBlk.StatusCode)
	}
	if ct := rBlk.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("expected application/json, got %s", ct)
	}
	if rBlk.Header.Get("X-Payguard-Completeness-Summary") != "COMPLETE" {
		t.Fatalf("blocked tx should have COMPLETE evidence, got %s", rBlk.Header.Get("X-Payguard-Completeness-Summary"))
	}
	if rBlk.Header.Get("X-Payguard-Signing-Status") != "HASH_ONLY" {
		t.Fatalf("expected HASH_ONLY signing status, got %s", rBlk.Header.Get("X-Payguard-Signing-Status"))
	}
	var blkBody bytes.Buffer
	_, _ = blkBody.ReadFrom(rBlk.Body)
	if strings.Contains(blkBody.String(), "hmac_tag_hex") {
		t.Fatalf("hmac_tag_hex leaked in evidence export!")
	}
	if rep, err := evidence.VerifyBundle(blkBody.Bytes(), nil); err != nil || !rep.Valid {
		t.Fatalf("single JSON bundle failed verify: %+v err=%v", rep, err)
	}

	// Partial evidence detection (AP2 present without receipt)
	rPart := doGet("/v1/permits/"+pidPart+"/evidence", user1Tok)
	defer rPart.Body.Close()
	if rPart.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for partial permit, got %d", rPart.StatusCode)
	}
	if rPart.Header.Get("X-Payguard-Completeness-Summary") != "PARTIAL" {
		t.Fatalf("expected PARTIAL completeness, got %s", rPart.Header.Get("X-Payguard-Completeness-Summary"))
	}
	if !strings.Contains(rPart.Header.Get("X-Payguard-Missing-Categories"), "AP2_RECEIPT") {
		t.Fatalf("expected AP2_RECEIPT in missing categories, got %q", rPart.Header.Get("X-Payguard-Missing-Categories"))
	}
	if !strings.Contains(rPart.Header.Get("Content-Disposition"), "PAYGUARD_EVIDENCE_"+pidPart+".json") {
		t.Fatalf("unexpected Content-Disposition: %s", rPart.Header.Get("Content-Disposition"))
	}

	// Bulk NDJSON export (Alice has 3 records; Bob's must NOT be included)
	rBulk := doGet("/v1/evidence/export?from=2026-12-01&to=2026-12-31", user1Tok)
	defer rBulk.Body.Close()
	if rBulk.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 bulk export, got %d", rBulk.StatusCode)
	}
	if ct := rBulk.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		t.Fatalf("expected application/x-ndjson, got %s", ct)
	}
	if rBulk.Header.Get("X-Payguard-Record-Count") != "3" {
		t.Fatalf("expected 3 Alice records, got %s", rBulk.Header.Get("X-Payguard-Record-Count"))
	}
	if !strings.Contains(rBulk.Header.Get("Content-Disposition"), "PAYGUARD_EVIDENCE_20261201_20261231.ndjson") {
		t.Fatalf("unexpected bulk filename header: %s", rBulk.Header.Get("Content-Disposition"))
	}
	var bulkBuf bytes.Buffer
	_, _ = bulkBuf.ReadFrom(rBulk.Body)
	lines := strings.Split(strings.TrimSpace(bulkBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 NDJSON lines, got %d", len(lines))
	}
	for i, line := range lines {
		if strings.Contains(line, "TX_BOB_1") {
			t.Fatalf("cross-user leak: Bob tx appeared in Alice export")
		}
		if rep, err := evidence.VerifyBundle([]byte(line), nil); err != nil || !rep.Valid {
			t.Fatalf("NDJSON line %d failed verify: %+v err=%v", i, rep, err)
		}
	}

	// Empty date range -> 204 No Content
	rEmpty := doGet("/v1/evidence/export?from=2020-01-01&to=2020-01-02", user1Tok)
	defer rEmpty.Body.Close()
	if rEmpty.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 empty export, got %d", rEmpty.StatusCode)
	}

	_ = crypto.ModeDevelopment
}

func base64URLNoPad(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out strings.Builder
	var val uint32
	bits := 0
	for _, c := range b {
		val = (val << 8) | uint32(c)
		bits += 8
		for bits >= 6 {
			bits -= 6
			out.WriteByte(enc[(val>>bits)&0x3f])
		}
	}
	if bits > 0 {
		out.WriteByte(enc[(val<<(6-bits))&0x3f])
	}
	return out.String()
}

func TestVPEBDurablePostgresFullLifecycleAndImmutability(t *testing.T) {
	env := newDurableEnv(t, server.SecurityConfig{}, false)
	_, aliceTok := env.createUserSession("vpeb_alice")
	_, bobTok := env.createUserSession("vpeb_bob")
	agentTok := env.registerAgent("AGT_VPEB_1")
	mPriv := env.onboardMerchant("MER_VPEB", "shop-vpeb.example", "PAYEE_VPEB", "vpeb-mkey-1")
	env.createApproveMission(aliceTok, "MIS_VPEB_1", "AGT_VPEB_1", 100000, 500000, 5, 10)
	env.grantCap("AGT_VPEB_1", "MIS_VPEB_1", 3600)

	nowUnix := env.now().Unix()
	quote, checkoutHash := signQuote(t, mPriv, "vpeb-mkey-1", "QT_VPEB_1", "MER_VPEB", "https://shop-vpeb.example", "PAYEE_VPEB", 50000, 1, nowUnix-5, nowUnix+300)

	// 1. Authorize -> ALLOW
	st, authResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, makeAuthBody(
		"TX_VPEB_PG_1", "IDEM_VPEB_PG_1", "MIS_VPEB_1", 1, "MER_VPEB", "https://shop-vpeb.example", "PAYEE_VPEB", 50000, 1, checkoutHash, quote,
	))
	if st != http.StatusOK || authResp["decision"] != "ALLOW" {
		t.Fatalf("authorize failed (%d): %s", st, raw)
	}
	permitID := authResp["permit"].(map[string]any)["permit_id"].(string)

	// 2. Dispatch -> PROVIDER_AUTHORIZED
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_VPEB_PG_1/dispatch", agentTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("dispatch failed (%d): %s", st, raw)
	}

	// 3. Capture -> CAPTURED
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_VPEB_PG_1/capture", agentTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("capture failed (%d): %s", st, raw)
	}

	// 4. Blocked attempt (wrong payee)
	st, blkResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, map[string]any{
		"tx_id":                    "TX_VPEB_PG_BLK",
		"idempotency_key":          "IDEM_VPEB_PG_BLK",
		"mission_id":               "MIS_VPEB_1",
		"expected_mission_version": 1,
		"merchant_id":              "MER_VPEB",
		"checkout_domain":          "shop-vpeb.example",
		"payee_id":                 "PAYEE_WRONG",
		"currency":                 "INR",
		"expected_total_paise":     50000,
		"line_items": []map[string]any{
			{"item_id": "ITEM-1", "title": "Ticket", "quantity": 1, "unit_price_paise": 50000},
		},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 50000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  50000,
		},
		"checkout_hash": "chk_vpeb_pg_blk",
	})
	if st != http.StatusOK || blkResp["decision"] != "BLOCK" {
		t.Fatalf("expected BLOCK (%d): %s", st, raw)
	}

	// 5. Retrieve single permit JSON evidence
	getRaw := func(path, tok string) (int, http.Header, []byte) {
		req, _ := http.NewRequest(http.MethodGet, env.ts.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, b
	}

	code, hdr, singleBytes := getRaw("/v1/permits/"+permitID+"/evidence", aliceTok)
	if code != http.StatusOK {
		t.Fatalf("GET permit evidence failed (%d): %s", code, string(singleBytes))
	}
	if !strings.Contains(hdr.Get("Content-Disposition"), "PAYGUARD_EVIDENCE_"+permitID+".json") {
		t.Fatalf("bad Content-Disposition: %s", hdr.Get("Content-Disposition"))
	}
	if strings.Contains(string(singleBytes), "hmac_tag_hex") {
		t.Fatalf("secret hmac_tag_hex leaked!")
	}
	var parsed evidence.Bundle
	if err := json.Unmarshal(singleBytes, &parsed); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	if parsed.Evidence.ProviderLifecycle.SettlementStatus != "CAPTURED_NOT_SETTLED" {
		t.Fatalf("expected CAPTURED_NOT_SETTLED, got %s", parsed.Evidence.ProviderLifecycle.SettlementStatus)
	}
	if len(parsed.Evidence.PolicyEvaluation.Rules) != 10 {
		t.Fatalf("expected 10 rules, got %d", len(parsed.Evidence.PolicyEvaluation.Rules))
	}
	wantEvTypes := []string{
		"AUTHORIZATION_EVALUATED",
		"PERMIT_ISSUED",
		"SENT_TO_PROVIDER",
		"AUTHORIZED_AT_PROVIDER",
		"CAPTURE_SENT",
		"CAPTURED",
	}
	if len(parsed.Evidence.ProviderLifecycle.Events) != len(wantEvTypes) {
		t.Fatalf("expected %d lifecycle events, got %d: %+v", len(wantEvTypes), len(parsed.Evidence.ProviderLifecycle.Events), parsed.Evidence.ProviderLifecycle.Events)
	}
	for i, want := range wantEvTypes {
		if parsed.Evidence.ProviderLifecycle.Events[i].EventType != want {
			t.Fatalf("event[%d] expected %s, got %s", i, want, parsed.Evidence.ProviderLifecycle.Events[i].EventType)
		}
	}
	if parsed.Integrity.SigningStatus != "HASH_ONLY" {
		t.Fatalf("expected HASH_ONLY, got %s", parsed.Integrity.SigningStatus)
	}

	// Cross-user access blocked
	if c, _, _ := getRaw("/v1/permits/"+permitID+"/evidence", bobTok); c != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user, got %d", c)
	}

	// 6. Bulk NDJSON export contains both captured & blocked records
	codeBulk, hdrBulk, bulkBytes := getRaw("/v1/evidence/export", aliceTok)
	if codeBulk != http.StatusOK {
		t.Fatalf("GET bulk export failed (%d): %s", codeBulk, string(bulkBytes))
	}
	if !strings.HasPrefix(hdrBulk.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("expected application/x-ndjson, got %s", hdrBulk.Get("Content-Type"))
	}
	if hdrBulk.Get("X-Payguard-Record-Count") != "2" {
		t.Fatalf("expected 2 records, got %s", hdrBulk.Get("X-Payguard-Record-Count"))
	}

	// 7. Cross-language verification: Go-generated JSON & NDJSON verified by Rust CLI `payguard evidence verify`!
	tmpDir := t.TempDir()
	jsonPath := filepath.Join(tmpDir, "single.json")
	ndjsonPath := filepath.Join(tmpDir, "bulk.ndjson")
	_ = os.WriteFile(jsonPath, singleBytes, 0o600)
	_ = os.WriteFile(ndjsonPath, bulkBytes, 0o600)
	cliBin := workerBinPath(t, env.root)
	if out, err := exec.Command(cliBin, "evidence", "verify", jsonPath).CombinedOutput(); err != nil {
		t.Fatalf("Rust CLI failed verifying Go-exported JSON: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(cliBin, "evidence", "verify", ndjsonPath).CombinedOutput(); err != nil {
		t.Fatalf("Rust CLI failed verifying Go-exported NDJSON: %v\n%s", err, string(out))
	}

	// 8. Verify PostgreSQL immutability trigger blocks UPDATE/DELETE on VPEB tables
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, env.pg.MigratorDSN)
	if err != nil {
		t.Fatalf("migrator connect: %v", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "UPDATE payment_evidence_snapshots SET merchant_id = 'TAMPERED'"); err == nil {
		t.Fatalf("expected immutability trigger to block UPDATE on payment_evidence_snapshots")
	}
	if _, err := conn.Exec(ctx, "DELETE FROM payment_evidence_events"); err == nil {
		t.Fatalf("expected immutability trigger to block DELETE on payment_evidence_events")
	}
}
