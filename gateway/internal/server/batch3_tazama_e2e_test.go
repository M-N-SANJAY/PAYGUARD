package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/arena"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/tazama"
)

func TestBatch3RiskHealthAndArenaEndpointsRBAC(t *testing.T) {
	root := findRepoRoot(t)
	h, err := tazama.StartLocalV4Harness()
	if err != nil {
		t.Fatalf("StartLocalV4Harness: %v", err)
	}
	defer h.Close()

	tc, err := tazama.NewClient(tazama.Config{
		Enabled:             true,
		TMSBaseURL:          h.TMSURL,
		NATSURL:             h.NATSURL,
		HTTPTimeout:         1 * time.Second,
		EvalTimeout:         1 * time.Second,
		BreakerThreshold:    3,
		BreakerResetTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer tc.Close()

	env := newDurableEnv(t, server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000}, false)
	defer env.ts.Close()

	// Build a gateway server with Tazama + ArenaExecutor attached to the same ephemeral PG repo.
	srv, err := server.NewWithOptions(env.repo, env.wc, nil, server.Options{
		KeyManager:      env.km,
		WebAuthn:        env.waSvc,
		AgentSigMaxSkew: 60 * time.Second,
		NowFunc:         env.now,
		Provider:        env.prov,
		RiskEvaluator:   tc,
		ArenaExecutor:   &arena.ExecutorAdapter{Root: root},
		AnchorService:   env.anchor,
		AuditVerifier:   env.auditVer,
		Security:        server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000},
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /v1/risk/health reports ok with real NATS + TMS harness.
	resp, err := http.Get(ts.URL + "/v1/risk/health")
	if err != nil {
		t.Fatalf("GET /v1/risk/health: %v", err)
	}
	var hs tazama.HealthStatus
	_ = json.NewDecoder(resp.Body).Decode(&hs)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !hs.TMSReachable || !hs.NATSConnected {
		t.Fatalf("unexpected risk health: status=%d %+v", resp.StatusCode, hs)
	}

	// 2. Unauthenticated access to /v1/arena/scenarios is rejected.
	rUnauth, _ := http.Get(ts.URL + "/v1/arena/scenarios")
	_ = rUnauth.Body.Close()
	if rUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth arena scenarios, got %d", rUnauth.StatusCode)
	}

	// 3. Admin lists all 74 scenarios.
	reqList, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/arena/scenarios", nil)
	reqList.Header.Set("Authorization", "Bearer "+testAdminToken)
	rList, err := http.DefaultClient.Do(reqList)
	if err != nil {
		t.Fatalf("list scenarios: %v", err)
	}
	var listBody struct {
		Scenarios []arena.ScenarioMetadata `json:"scenarios"`
	}
	_ = json.NewDecoder(rList.Body).Decode(&listBody)
	_ = rList.Body.Close()
	if rList.StatusCode != http.StatusOK || len(listBody.Scenarios) != 74 {
		t.Fatalf("expected 74 scenarios, got status=%d count=%d", rList.StatusCode, len(listBody.Scenarios))
	}

	// 4. Admin runs single scenario via POST /v1/arena/runs (PROTECTION_ON, A01) and persists run in PG.
	runPayload := []byte(`{"mode":"PROTECTION_ON","scenario_id":"A01"}`)
	reqRun, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/arena/runs", bytes.NewReader(runPayload))
	reqRun.Header.Set("Authorization", "Bearer "+testAdminToken)
	reqRun.Header.Set("Content-Type", "application/json")
	rRun, err := http.DefaultClient.Do(reqRun)
	if err != nil {
		t.Fatalf("POST /v1/arena/runs: %v", err)
	}
	var sc arena.Scorecard
	_ = json.NewDecoder(rRun.Body).Decode(&sc)
	_ = rRun.Body.Close()
	if rRun.StatusCode != http.StatusOK || sc.BlockedCount != 1 || sc.FailedCount != 0 {
		t.Fatalf("expected A01 BLOCKED via API, got status=%d %+v", rRun.StatusCode, sc)
	}

	// 5. Persisted run is retrievable via GET /v1/arena/runs/{run_id}.
	reqGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/arena/runs/"+sc.RunID, nil)
	reqGet.Header.Set("Authorization", "Bearer "+testAdminToken)
	rGet, err := http.DefaultClient.Do(reqGet)
	if err != nil {
		t.Fatalf("GET /v1/arena/runs/{id}: %v", err)
	}
	_ = rGet.Body.Close()
	if rGet.StatusCode != http.StatusOK {
		t.Fatalf("expected persisted arena run 200, got %d", rGet.StatusCode)
	}

	// 6. Verify audit chain stayed valid after persisting Attack Arena run event.
	rep, err := env.auditVer.Verify(context.Background())
	if err != nil || !rep.Valid {
		t.Fatalf("audit verify failed after arena run: err=%v rep=%+v", err, rep)
	}
}
