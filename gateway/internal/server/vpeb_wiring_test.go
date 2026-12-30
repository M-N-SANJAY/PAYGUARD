package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/server"
)

func TestVPEBPostgresWiringReadinessFailureSemanticsAndRestart(t *testing.T) {
	ctx := context.Background()

	// 1. Unconfigured in-memory gateway reports evidence_store_status=unconfigured and 501 EVIDENCE_STORE_UNCONFIGURED.
	memStore, _, memTS, memNow := newBatch1TestGateway(t, crypto.ModeDevelopment)
	_, memTok := createTestSessionToken(t, memStore, "mem_owner", "Mem Owner", *memNow)

	resp, body, raw := doHTTPJSON(t, memTS, http.MethodGet, "/healthz", "", nil, nil)
	if resp.StatusCode != http.StatusOK ||
		body["database_status"] != "not_configured" ||
		body["evidence_store_status"] != "unconfigured" ||
		body["evidence_store_backend"] != "none" {
		t.Fatalf("unexpected unconfigured /healthz: %d %s", resp.StatusCode, raw)
	}
	resp, body, raw = doHTTPJSON(t, memTS, http.MethodGet, "/v1/evidence/export", memTok, nil, nil)
	if resp.StatusCode != http.StatusNotImplemented || body["error_code"] != "EVIDENCE_STORE_UNCONFIGURED" {
		t.Fatalf("expected 501 EVIDENCE_STORE_UNCONFIGURED, got %d %s", resp.StatusCode, raw)
	}
	resp, body, raw = doHTTPJSON(t, memTS, http.MethodGet, "/v1/permits/PMT_MISSING/evidence", memTok, nil, nil)
	if resp.StatusCode != http.StatusNotImplemented || body["error_code"] != "EVIDENCE_STORE_UNCONFIGURED" {
		t.Fatalf("expected 501 EVIDENCE_STORE_UNCONFIGURED on permit endpoint, got %d %s", resp.StatusCode, raw)
	}

	// 2. PostgreSQL connected with migration 0006_vpeb_evidence missing reports schema_missing (NOT ready) and 503 EVIDENCE_STORE_SCHEMA_MISSING.
	env := newDurableEnv(t, server.SecurityConfig{}, false)
	migrationsDir := filepath.Join(env.root, "db", "migrations")
	migrator := db.NewMigrator(env.pg.MigratorDSN, migrationsDir)
	if rolled, err := migrator.MigrateDown(ctx, 1); err != nil || rolled != 1 {
		t.Fatalf("MigrateDown(1) for 0006 check failed: rolled=%d err=%v", rolled, err)
	}

	st, body, raw := env.doJSON(http.MethodGet, "/healthz", "", nil)
	if st != http.StatusOK ||
		body["database_status"] != "ok" ||
		body["evidence_store_status"] != "schema_missing" ||
		body["evidence_store_backend"] != "postgresql" {
		t.Fatalf("expected database_status=ok and evidence_store_status=schema_missing, got %d %s", st, raw)
	}

	_, bobTok := env.createUserSession("wire_bob")
	pk := newTestPasskey(t, "localhost", "http://localhost:5173")
	st, body, raw = env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/begin", "", map[string]any{
		"username":     "wire_alice",
		"display_name": "Wire Alice",
	})
	if st != http.StatusOK {
		t.Fatalf("register/begin failed: %d %s", st, raw)
	}
	chalID := body["challenge_id"].(string)
	st, body, raw = env.doJSON(http.MethodPost, "/v1/auth/webauthn/register/finish", "", map[string]any{
		"challenge_id": chalID,
		"credential":   pk.createAttestationPayload(t, extractChallengeB64(body)),
	})
	if st != http.StatusCreated {
		t.Fatalf("register/finish failed: %d %s", st, raw)
	}
	aliceTok := body["session_token"].(string)

	st, body, raw = env.doJSON(http.MethodGet, "/v1/evidence/export", aliceTok, nil)
	if st != http.StatusServiceUnavailable || body["error_code"] != "EVIDENCE_STORE_SCHEMA_MISSING" {
		t.Fatalf("expected 503 EVIDENCE_STORE_SCHEMA_MISSING, got %d %s", st, raw)
	}

	// 3. Apply migration 0006_vpeb_evidence -> /healthz reports evidence_store_status=ready.
	if applied, err := migrator.MigrateUp(ctx); err != nil || applied != 1 {
		t.Fatalf("MigrateUp failed: applied=%d err=%v", applied, err)
	}
	st, body, raw = env.doJSON(http.MethodGet, "/healthz", "", nil)
	if st != http.StatusOK ||
		body["database_status"] != "ok" ||
		body["evidence_store_status"] != "ready" ||
		body["evidence_store_backend"] != "postgresql" {
		t.Fatalf("expected evidence_store_status=ready after 0006 migration, got %d %s", st, raw)
	}

	// 4. Execute real payments (1 captured ALLOW, 1 blocked) generating PostgreSQL VPEB records.
	agentTok := env.registerAgent("AGT_WIRE_1")
	mPriv := env.onboardMerchant("MER_WIRE", "shop-wire.example", "PAYEE_WIRE", "wire-mkey-1")
	env.createApproveMission(aliceTok, "MIS_WIRE_1", "AGT_WIRE_1", 100000, 500000, 5, 10)
	env.grantCap("AGT_WIRE_1", "MIS_WIRE_1", 3600)

	nowUnix := env.now().Unix()
	quote, checkoutHash := signQuote(t, mPriv, "wire-mkey-1", "QT_WIRE_1", "MER_WIRE", "https://shop-wire.example", "PAYEE_WIRE", 45000, 1, nowUnix-5, nowUnix+300)
	st, authResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, makeAuthBody(
		"TX_WIRE_OK", "IDEM_WIRE_OK", "MIS_WIRE_1", 1, "MER_WIRE", "https://shop-wire.example", "PAYEE_WIRE", 45000, 1, checkoutHash, quote,
	))
	if st != http.StatusOK || authResp["decision"] != "ALLOW" {
		t.Fatalf("authorize OK failed (%d): %s", st, raw)
	}
	permitID := authResp["permit"].(map[string]any)["permit_id"].(string)

	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_WIRE_OK/dispatch", agentTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("dispatch failed (%d): %s", st, raw)
	}
	st, _, raw = env.doJSON(http.MethodPost, "/v1/payments/TX_WIRE_OK/capture", agentTok, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("capture failed (%d): %s", st, raw)
	}

	st, blkResp, raw := env.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, map[string]any{
		"tx_id":                    "TX_WIRE_BLK",
		"idempotency_key":          "IDEM_WIRE_BLK",
		"mission_id":               "MIS_WIRE_1",
		"expected_mission_version": 1,
		"merchant_id":              "MER_WIRE",
		"checkout_domain":          "shop-wire.example",
		"payee_id":                 "PAYEE_WRONG",
		"currency":                 "INR",
		"expected_total_paise":     45000,
		"line_items":               []map[string]any{{"item_id": "ITEM-1", "title": "Item", "quantity": 1, "unit_price_paise": 45000}},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": 45000,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  45000,
		},
		"checkout_hash": "chk_wire_blk",
	})
	if st != http.StatusOK || blkResp["decision"] != "BLOCK" {
		t.Fatalf("expected BLOCK on wrong payee, got %d %s", st, raw)
	}

	verifySingleAndBulk := func(phase string) {
		t.Helper()
		// Single JSON
		req1, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/permits/"+permitID+"/evidence", nil)
		req1.Header.Set("Authorization", "Bearer "+aliceTok)
		r1, err := http.DefaultClient.Do(req1)
		if err != nil {
			t.Fatalf("%s single export err: %v", phase, err)
		}
		defer r1.Body.Close()
		if r1.StatusCode != http.StatusOK || !strings.HasPrefix(r1.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s expected 200 JSON single export, got %d ct=%s", phase, r1.StatusCode, r1.Header.Get("Content-Type"))
		}
		var b1 bytes.Buffer
		_, _ = b1.ReadFrom(r1.Body)
		if rep, err := evidence.VerifyBundle(b1.Bytes(), nil); err != nil || !rep.Valid {
			t.Fatalf("%s single JSON verify failed: %+v err=%v", phase, rep, err)
		}

		// Bulk NDJSON (2 records)
		req2, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/evidence/export", nil)
		req2.Header.Set("Authorization", "Bearer "+aliceTok)
		r2, err := http.DefaultClient.Do(req2)
		if err != nil {
			t.Fatalf("%s bulk export err: %v", phase, err)
		}
		defer r2.Body.Close()
		if r2.StatusCode != http.StatusOK || !strings.HasPrefix(r2.Header.Get("Content-Type"), "application/x-ndjson") {
			t.Fatalf("%s expected 200 NDJSON bulk export, got %d ct=%s", phase, r2.StatusCode, r2.Header.Get("Content-Type"))
		}
		var b2 bytes.Buffer
		_, _ = b2.ReadFrom(r2.Body)
		lines := strings.Split(strings.TrimSpace(b2.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s expected 2 NDJSON lines, got %d", phase, len(lines))
		}
		for i, line := range lines {
			if rep, err := evidence.VerifyBundle([]byte(line), nil); err != nil || !rep.Valid {
				t.Fatalf("%s NDJSON line %d verify failed: %+v err=%v", phase, i, rep, err)
			}
		}

		// Cross-user rejected
		reqX, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/permits/"+permitID+"/evidence", nil)
		reqX.Header.Set("Authorization", "Bearer "+bobTok)
		rX, err := http.DefaultClient.Do(reqX)
		if err != nil {
			t.Fatalf("%s cross-user err: %v", phase, err)
		}
		defer rX.Body.Close()
		if rX.StatusCode != http.StatusForbidden {
			t.Fatalf("%s expected 403 cross-user, got %d", phase, rX.StatusCode)
		}
		var xBody map[string]any
		_ = json.NewDecoder(rX.Body).Decode(&xBody)
		if xBody["error_code"] != "EVIDENCE_ACCESS_DENIED" {
			t.Fatalf("%s expected EVIDENCE_ACCESS_DENIED, got %+v", phase, xBody)
		}
	}

	verifySingleAndBulk("pre-restart")

	// 5. Full gateway restart preserves PostgreSQL evidence and authenticated session.
	env.restart(false)
	st, body, raw = env.doJSON(http.MethodGet, "/healthz", "", nil)
	if st != http.StatusOK || body["evidence_store_status"] != "ready" {
		t.Fatalf("post-restart /healthz not ready: %d %s", st, raw)
	}
	verifySingleAndBulk("post-restart")

	// 6. Temporary DB outage yields 503 DATABASE_UNAVAILABLE (distinct from 501 EVIDENCE_STORE_UNCONFIGURED).
	env.pg.Stop(t)
	st, body, raw = env.doJSON(http.MethodGet, "/healthz", "", nil)
	if st != http.StatusServiceUnavailable || body["database_status"] != "unavailable" {
		t.Fatalf("expected 503 database_status=unavailable during outage, got %d %s", st, raw)
	}
	st, body, raw = env.doJSON(http.MethodGet, "/v1/evidence/export", aliceTok, nil)
	if st != http.StatusServiceUnavailable || body["error_code"] != "DATABASE_UNAVAILABLE" {
		t.Fatalf("expected 503 DATABASE_UNAVAILABLE during outage, got %d %s", st, raw)
	}
}
