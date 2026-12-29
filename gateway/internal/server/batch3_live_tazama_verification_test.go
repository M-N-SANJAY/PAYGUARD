package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/tazama"
	"github.com/payguard/gateway/internal/worker"
)

func liveNonce() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("150405"), hex.EncodeToString(b[:]))
}

func requireLiveTazama(t *testing.T) (tmsURL, natsURL string) {
	t.Helper()
	if os.Getenv("PAYGUARD_TEST_LIVE_TAZAMA") != "1" {
		t.Skip("set PAYGUARD_TEST_LIVE_TAZAMA=1 with running tazama/docker-compose.tazama.yml stack to execute")
	}
	cfg := tazama.ConfigFromEnv()
	return cfg.TMSBaseURL, cfg.NATSURL
}

func newLiveGateway(t *testing.T, env *durableEnv, tc *tazama.Client) *httptest.Server {
	t.Helper()
	srv, err := server.NewWithOptions(env.repo, env.wc, nil, server.Options{
		KeyManager:      env.km,
		WebAuthn:        env.waSvc,
		AgentSigMaxSkew: 60 * time.Second,
		NowFunc:         env.now,
		Provider:        env.prov,
		RiskEvaluator:   tc,
		AnchorService:   env.anchor,
		AuditVerifier:   env.auditVer,
		Security:        server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000},
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func postJSONAt(t *testing.T, baseURL, method, path, bearer string, body any) (int, map[string]any, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m, string(raw)
}

func dockerCmd(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v failed: %v\n%s", args, err, string(out))
	}
}

func waitHTTP200(t *testing.T, url string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for HTTP 200 at %s", url)
}

func TestLiveTazamaV4_EndToEndAndAuthorityInvariant(t *testing.T) {
	tmsURL, natsURL := requireLiveTazama(t)
	nonce := liveNonce()

	env := newDurableEnv(t, server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000}, false)
	tc, err := tazama.NewClient(tazama.Config{
		Enabled:             true,
		TMSBaseURL:          tmsURL,
		NATSURL:             natsURL,
		HTTPTimeout:         3 * time.Second,
		EvalTimeout:         6 * time.Second,
		MaxHTTPRetries:      1,
		MaxResultAge:        30 * time.Second,
		BreakerThreshold:    3,
		BreakerResetTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("tazama.NewClient: %v", err)
	}
	defer tc.Close()
	tc.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)

	ts := newLiveGateway(t, env, tc)

	ctx := context.Background()
	hs := tc.Health(ctx)
	if !hs.TMSReachable || !hs.NATSConnected || hs.Status != "ok" {
		t.Fatalf("live Tazama not healthy: %+v", hs)
	}
	t.Logf("LIVE_HEALTH status=%s tms=%v nats=%v circuit=%s", hs.Status, hs.TMSReachable, hs.NATSConnected, hs.CircuitState)

	// Setup user, agent, merchant, mission, capability, signed quote.
	_, userTok := env.createUserSession("live-user-" + nonce)
	agentID := "AGT_LIVE_" + nonce
	agentTok := env.registerAgent(agentID)
	merchantID := "MER_LIVE_" + nonce
	payeeID := "PAYEE_LIVE_" + nonce
	keyID := "MER_KEY_" + nonce
	domain := "shop-live.example"
	merPriv := env.onboardMerchant(merchantID, domain, payeeID, keyID)
	missionID := "MIS_LIVE_" + nonce
	m := env.createApproveMission(userTok, missionID, agentID, 150000, 200000, 2, 2)
	mVer := int(m["current_version"].(float64))
	env.grantCap(agentID, missionID, 3600)

	nowUnix := env.now().Unix()
	quote, chHash := signQuote(t, merPriv, keyID, "QT_LIVE_"+nonce, merchantID, domain, payeeID, 123456, 1, nowUnix-5, nowUnix+300)
	txID := "TX_LIVE_E2E_" + nonce
	authBody := makeAuthBody(txID, "IDEM_"+txID, missionID, mVer, merchantID, domain, payeeID, 123456, 1, chHash, quote)

	// Case 1: Legitimate purchase through live Tazama v4.0.0 -> Rust authorization -> permit -> dispatch -> capture.
	st, resp, raw := postJSONAt(t, ts.URL, http.MethodPost, "/v1/payments/authorize", agentTok, authBody)
	if st != http.StatusOK {
		t.Fatalf("authorize HTTP %d: %s", st, raw)
	}
	decision, _ := resp["decision"].(string)
	permitIssued, _ := resp["permit_issued"].(bool)
	t.Logf("CASE1_AUTH tx_id=%s decision=%s permit_issued=%v reason_codes=%v", txID, decision, permitIssued, resp["reason_codes"])

	// Query PAYGUARD durable risk_evaluations row regardless of ALLOW/ASK_USER so we always have exact trace evidence.
	var (
		evalID, tazEvalID, tazMsgID, e2eID, verdict, tazStatus, policyVer string
		score                                                             *float64
		alertThr, interdictThr                                            *float64
		latencyMs                                                         int
		evDigest                                                          []byte
		evalAt                                                            time.Time
	)
	err = env.verifierPool.QueryRow(ctx, `
		SELECT evaluation_id::text, COALESCE(tazama_evaluation_id,''), COALESCE(tazama_msg_id,''),
		       COALESCE(end_to_end_id,''), verdict, COALESCE(tazama_status,''), policy_version,
		       typology_score::float8, alert_threshold::float8, interdiction_threshold::float8,
		       latency_ms, COALESCE(evidence_digest_sha256,'\x'::bytea), evaluated_at
		FROM risk_evaluations WHERE tx_id = $1 ORDER BY created_at DESC LIMIT 1
	`, txID).Scan(&evalID, &tazEvalID, &tazMsgID, &e2eID, &verdict, &tazStatus, &policyVer,
		&score, &alertThr, &interdictThr, &latencyMs, &evDigest, &evalAt)
	if err != nil {
		t.Fatalf("query risk_evaluations for %s: %v", txID, err)
	}
	scoreStr, alertStr, interdictStr := "nil", "nil", "nil"
	if score != nil {
		scoreStr = fmt.Sprintf("%.2f", *score)
	}
	if alertThr != nil {
		alertStr = fmt.Sprintf("%.2f", *alertThr)
	}
	if interdictThr != nil {
		interdictStr = fmt.Sprintf("%.2f", *interdictThr)
	}
	t.Logf("CASE1_RISK_EVAL tx_id=%s pg_eval_id=%s tazama_evaluation_id=%s tazama_msg_id=%s end_to_end_id=%s verdict=%s tazama_status=%s score=%s alert_thr=%s interdict_thr=%s latency_ms=%d policy=%s digest=%s evaluated_at=%s",
		txID, evalID, tazEvalID, tazMsgID, e2eID, verdict, tazStatus, scoreStr, alertStr, interdictStr, latencyMs, policyVer, hex.EncodeToString(evDigest), evalAt.UTC().Format(time.RFC3339Nano))

	if decision != "ALLOW" || !permitIssued {
		t.Fatalf("expected live legitimate purchase ALLOW+permit (got decision=%s permit=%v raw=%s)", decision, permitIssued, raw)
	}
	if tazEvalID == "" || tazMsgID == "" || e2eID == "" {
		t.Fatalf("missing Tazama correlation identifiers in risk_evaluations")
	}

	// Dispatch & capture through MockProvider.
	dSt, dResp, dRaw := postJSONAt(t, ts.URL, http.MethodPost, "/v1/payments/"+txID+"/dispatch", agentTok, nil)
	if dSt != http.StatusOK {
		t.Fatalf("dispatch HTTP %d: %s", dSt, dRaw)
	}
	t.Logf("CASE1_DISPATCH tx_id=%s outcome=%v state=%v", txID, dResp["outcome"], dResp["state"])

	cSt, cResp, cRaw := postJSONAt(t, ts.URL, http.MethodPost, "/v1/payments/"+txID+"/capture", agentTok, nil)
	if cSt != http.StatusOK {
		t.Fatalf("capture HTTP %d: %s", cSt, cRaw)
	}
	t.Logf("CASE1_CAPTURE tx_id=%s outcome=%v state=%v", txID, cResp["outcome"], cResp["state"])

	// Inspect post-payment feedback events (truthfully recording Tazama v4.0.0 PK constraint behavior if any).
	fbRows, err := env.verifierPool.Query(ctx, `
		SELECT payment_stage, iso_tx_sts, tazama_msg_id, end_to_end_id, delivered, COALESCE(error_message,'')
		FROM risk_feedback_events WHERE tx_id = $1 ORDER BY sent_at ASC
	`, txID)
	if err != nil {
		t.Fatalf("query risk_feedback_events: %v", err)
	}
	defer fbRows.Close()
	fbCount := 0
	for fbRows.Next() {
		var stage, isoSts, fbMsgID, fbE2E, errMsg string
		var delivered bool
		if err := fbRows.Scan(&stage, &isoSts, &fbMsgID, &fbE2E, &delivered, &errMsg); err == nil {
			fbCount++
			t.Logf("CASE1_FEEDBACK stage=%s iso_tx_sts=%s msg_id=%s e2e=%s delivered=%v err=%q", stage, isoSts, fbMsgID, fbE2E, delivered, errMsg)
		}
	}
	t.Logf("CASE1_FEEDBACK_COUNT=%d", fbCount)

	// Verify audit chain integrity.
	rep, err := env.auditVer.Verify(ctx)
	if err != nil || !rep.Valid {
		t.Fatalf("audit verify failed: err=%v rep=%+v", err, rep)
	}
	t.Logf("CASE1_AUDIT valid=%v total_events=%d checkpoints=%d", rep.Valid, rep.EventsChecked, rep.CheckpointsChecked)

	// Case 2a: Over-budget request through gateway -> BLOCK, 0 permits, 0 new provider calls.
	provCallsBefore := env.prov.TotalCalls()
	overQuote, overHash := signQuote(t, merPriv, keyID, "QT_OVER_"+nonce, merchantID, domain, payeeID, 999999, 1, nowUnix-5, nowUnix+300)
	overTxID := "TX_LIVE_OVER_" + nonce
	overBody := makeAuthBody(overTxID, "IDEM_"+overTxID, missionID, mVer, merchantID, domain, payeeID, 999999, 1, overHash, overQuote)
	oSt, oResp, oRaw := postJSONAt(t, ts.URL, http.MethodPost, "/v1/payments/authorize", agentTok, overBody)
	if oSt != http.StatusOK || oResp["decision"] != "BLOCK" || oResp["permit_issued"] != false {
		t.Fatalf("expected over-budget BLOCK with no permit, got HTTP %d: %s", oSt, oRaw)
	}
	if env.prov.TotalCalls() != provCallsBefore {
		t.Fatalf("over-budget BLOCK must not invoke provider")
	}
	t.Logf("CASE2A_OVERBUDGET tx_id=%s decision=%v permit_issued=%v reason_codes=%v prov_delta=%d",
		overTxID, oResp["decision"], oResp["permit_issued"], oResp["reason_codes"], env.prov.TotalCalls()-provCallsBefore)

	// Case 2b: Direct Rust EvaluateAuthoritative with REAL live Tazama CLEAR evidence on an over-budget request -> MUST still BLOCK.
	snap, err := env.repo.PreflightAuthorizeSnapshot(ctx, agentID, worker.RustAuthorizationRequest{
		TxID:                   "TX_LIVE_CLEAR_VS_BLOCK_" + nonce,
		IdempotencyKey:         "IDEM_CLEAR_VS_BLOCK_" + nonce,
		ClaimedAgentID:         agentID,
		MissionID:              missionID,
		ExpectedMissionVersion: uint64(mVer),
		MerchantID:             merchantID,
		CheckoutDomain:         domain,
		PayeeID:                payeeID,
		Currency:               "INR",
		ExpectedTotalPaise:     999999,
		LineItems:              []worker.LineItem{{ItemID: "ITEM-1", Title: "Ticket", Quantity: 1, UnitPricePaise: 999999}},
		PriceBreakdown:         worker.PriceBreakdown{ItemsSubtotalPaise: 999999, Fees: []worker.FeeEntry{}, FinalPayablePaise: 999999},
		CheckoutHash:           overHash,
	}, env.now())
	if err != nil {
		t.Fatalf("PreflightAuthorizeSnapshot: %v", err)
	}
	rawOverQuote, _ := json.Marshal(overQuote)
	out, err := env.wc.EvaluateAuthoritative(worker.AuthoritativeEvalInput{
		AuthenticatedAgentID:    agentID,
		Mission:                 snap.MissionSnap,
		Merchant:                snap.MerchantSnap,
		RecentAttemptTimestamps: snap.RecentAttemptTS,
		RequireExternalRisk:     true,
		ExternalRisk: &worker.ExternalRiskEvidence{
			PolicyVersion:      policyVer,
			TxID:               "TX_LIVE_CLEAR_VS_BLOCK_" + nonce,
			MissionID:          missionID,
			MerchantID:         merchantID,
			PayeeID:            payeeID,
			AmountPaise:        999999,
			Currency:           "INR",
			Verdict:            verdict, // real live verdict ("CLEAR") from Case 1
			TazamaEvaluationID: &tazEvalID,
			TazamaMsgID:        &tazMsgID,
			EndToEndID:         &e2eID,
			EvaluatedAtUnixTS:  evalAt.Unix(),
			MaxAgeSecs:         60,
		},
		Request: worker.RustAuthorizationRequest{
			TxID:                   "TX_LIVE_CLEAR_VS_BLOCK_" + nonce,
			IdempotencyKey:         "IDEM_CLEAR_VS_BLOCK_" + nonce,
			ClaimedAgentID:         agentID,
			MissionID:              missionID,
			ExpectedMissionVersion: uint64(mVer),
			MerchantID:             merchantID,
			CheckoutDomain:         domain,
			PayeeID:                payeeID,
			Currency:               "INR",
			ExpectedTotalPaise:     999999,
			LineItems:              []worker.LineItem{{ItemID: "ITEM-1", Title: "Ticket", Quantity: 1, UnitPricePaise: 999999}},
			PriceBreakdown:         worker.PriceBreakdown{ItemsSubtotalPaise: 999999, Fees: []worker.FeeEntry{}, FinalPayablePaise: 999999},
			CheckoutHash:           overHash,
			SellerQuote:            rawOverQuote,
		},
	})
	if err != nil {
		t.Fatalf("EvaluateAuthoritative: %v", err)
	}
	if out.Response.Decision != "BLOCK" || out.Response.Permit != nil {
		t.Fatalf("Rust allowed over-budget tx despite core violation when Tazama=%s: %+v", verdict, out.Response)
	}
	t.Logf("CASE2B_CLEAR_CANNOT_OVERRIDE_BLOCK tazama_verdict=%s real_eval_id=%s rust_decision=%s reasons=%v permit_nil=%v",
		verdict, tazEvalID, out.Response.Decision, out.Response.ReasonCodes, out.Response.Permit == nil)
}

func TestLiveTazamaV4_FailureHandling(t *testing.T) {
	tmsURL, natsURL := requireLiveTazama(t)
	ctx := context.Background()

	// Helper to set up a fresh mission+agent+merchant in an isolated durableEnv.
	setupTx := func(env *durableEnv, tag string) (agentTok string, makeBody func(txID string) map[string]any) {
		n := liveNonce() + "_" + tag
		_, userTok := env.createUserSession("fail-user-" + n)
		agentID := "AGT_FAIL_" + n
		agentTok = env.registerAgent(agentID)
		merchantID := "MER_FAIL_" + n
		payeeID := "PAYEE_FAIL_" + n
		keyID := "KEY_FAIL_" + n
		domain := "fail-live.example"
		merPriv := env.onboardMerchant(merchantID, domain, payeeID, keyID)
		missionID := "MIS_FAIL_" + n
		m := env.createApproveMission(userTok, missionID, agentID, 150000, 500000, 5, 5)
		mVer := int(m["current_version"].(float64))
		env.grantCap(agentID, missionID, 3600)
		makeBody = func(txID string) map[string]any {
			nowUnix := env.now().Unix()
			q, ch := signQuote(t, merPriv, keyID, "QT_"+txID, merchantID, domain, payeeID, 50000, 1, nowUnix-5, nowUnix+300)
			return makeAuthBody(txID, "IDEM_"+txID, missionID, mVer, merchantID, domain, payeeID, 50000, 1, ch, q)
		}
		return agentTok, makeBody
	}

	assertFailClosed := func(t *testing.T, tsURL, agentTok string, provCalls func() int, txID string, body map[string]any, wantReason string) {
		t.Helper()
		before := provCalls()
		st, resp, raw := postJSONAt(t, tsURL, http.MethodPost, "/v1/payments/authorize", agentTok, body)
		if st != http.StatusOK {
			t.Fatalf("expected HTTP 200 fail-closed BLOCK, got %d: %s", st, raw)
		}
		if resp["decision"] != "BLOCK" || resp["permit_issued"] != false {
			t.Fatalf("expected decision=BLOCK permit_issued=false, got %s", raw)
		}
		if provCalls() != before {
			t.Fatalf("fail-closed BLOCK must not invoke payment provider")
		}
		if wantReason != "" && !hasReason(resp, wantReason) {
			t.Fatalf("expected reason %s in %v (raw=%s)", wantReason, resp["reason_codes"], raw)
		}
		t.Logf("FAIL_CLOSED_OK tx_id=%s decision=%v permit_issued=%v reasons=%v prov_delta=%d",
			txID, resp["decision"], resp["permit_issued"], resp["reason_codes"], provCalls()-before)
	}

	// Subtest 1-3: Inject invalid/mismatched/replayed messages directly onto live NATS using an isolated subject
	// so the real relay-ea does not race our test publisher.
	t.Run("malformed_mismatched_and_replayed_over_live_nats", func(t *testing.T) {
		// First obtain a real genuine evaluationID from the live Tazama v4.0.0 pipeline.
		env := newDurableEnv(t, server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000}, false)
		realTC, err := tazama.NewClient(tazama.Config{
			Enabled:             true,
			TMSBaseURL:          tmsURL,
			NATSURL:             natsURL,
			HTTPTimeout:         3 * time.Second,
			EvalTimeout:         6 * time.Second,
			BreakerThreshold:    5,
			BreakerResetTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("real NewClient: %v", err)
		}
		defer realTC.Close()
		realTC.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)
		realTS := newLiveGateway(t, env, realTC)

		agentTok, mkBody := setupTx(env, "seed")
		seedTx := "TX_SEED_" + liveNonce()
		st, resp, raw := postJSONAt(t, realTS.URL, http.MethodPost, "/v1/payments/authorize", agentTok, mkBody(seedTx))
		if st != http.StatusOK || resp["decision"] != "ALLOW" {
			t.Fatalf("seed live tx failed (%d): %s", st, raw)
		}
		var realEvalID string
		if err := env.verifierPool.QueryRow(ctx, "SELECT tazama_evaluation_id FROM risk_evaluations WHERE tx_id=$1 LIMIT 1", seedTx).Scan(&realEvalID); err != nil || realEvalID == "" {
			t.Fatalf("seed evaluationID lookup failed: err=%v id=%q", err, realEvalID)
		}
		t.Logf("SEED_REAL_EVAL_ID=%s (from tx_id=%s)", realEvalID, seedTx)

		// Now attach a test client to live NATS on an isolated adjudication subject.
		isoSubj := "payguard.tazama.verify.fail." + liveNonce()
		injTC, err := tazama.NewClient(tazama.Config{
			Enabled:             true,
			TMSBaseURL:          tmsURL,
			NATSURL:             natsURL,
			AdjudicationSubject: isoSubj,
			InterdictionSubject: isoSubj + ".int",
			HTTPTimeout:         3 * time.Second,
			EvalTimeout:         3 * time.Second,
			BreakerThreshold:    10,
			BreakerResetTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("inj NewClient: %v", err)
		}
		defer injTC.Close()
		injTC.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)
		injTS := newLiveGateway(t, env, injTC)

		nc, err := nats.Connect(natsURL, nats.Timeout(2*time.Second))
		if err != nil {
			t.Fatalf("nats.Connect(%s): %v", natsURL, err)
		}
		defer nc.Close()

		publishLater := func(payload []byte) {
			go func() {
				time.Sleep(150 * time.Millisecond)
				_ = nc.Publish(isoSubj, payload)
				_ = nc.Flush()
			}()
		}

		// 1. Malformed CMSRequest (missing evaluationID & typologyResult, matching MsgId so it reaches ValidateAndMapCMSRequest)
		txMal := "TX_FAIL_MAL_" + liveNonce()
		malMsgID, malE2E := injTC.DeterministicIDs(txMal)
		malPayload, _ := json.Marshal(map[string]any{
			"message": "malformed",
			"report":  map[string]any{"status": "NALT"},
			"transaction": map[string]any{
				"TenantId": "DEFAULT",
				"FIToFIPmtSts": map[string]any{
					"GrpHdr":      map[string]any{"MsgId": malMsgID},
					"TxInfAndSts": map[string]any{"OrgnlInstrId": txMal, "OrgnlEndToEndId": malE2E},
				},
			},
		})
		publishLater(malPayload)
		assertFailClosed(t, injTS.URL, agentTok, env.prov.TotalCalls, txMal, mkBody(txMal), "TAZAMA_MALFORMED_RESULT")

		// 2. Mismatched correlation (matching MsgId, wrong OrgnlEndToEndId)
		txMis := "TX_FAIL_MIS_" + liveNonce()
		misMsgID, _ := injTC.DeterministicIDs(txMis)
		misPayload, _ := json.Marshal(map[string]any{
			"message": "mismatched",
			"report": map[string]any{
				"evaluationID": "eval-mismatch-" + liveNonce(),
				"status":       "NALT",
				"timestamp":    time.Now().UTC().Format(time.RFC3339Nano),
				"tadpResult": map[string]any{
					"typologyResult": []map[string]any{
						{"id": "typology-processor", "cfg": "999-901-902@4.0.0", "result": 0, "workflow": map[string]any{"alertThreshold": 300}},
					},
				},
			},
			"transaction": map[string]any{
				"TenantId": "DEFAULT",
				"FIToFIPmtSts": map[string]any{
					"GrpHdr":      map[string]any{"MsgId": misMsgID},
					"TxInfAndSts": map[string]any{"OrgnlInstrId": txMis, "OrgnlEndToEndId": "PGE2E-WRONG-TARGET"},
				},
			},
		})
		publishLater(misPayload)
		assertFailClosed(t, injTS.URL, agentTok, env.prov.TotalCalls, txMis, mkBody(txMis), "TAZAMA_CORRELATION_MISMATCH")

		// 3. Replayed REAL evaluationID from seed transaction
		txRep := "TX_FAIL_REP_" + liveNonce()
		repMsgID, repE2E := injTC.DeterministicIDs(txRep)
		repPayload, _ := json.Marshal(map[string]any{
			"message": "replayed",
			"report": map[string]any{
				"evaluationID": realEvalID,
				"status":       "NALT",
				"timestamp":    time.Now().UTC().Format(time.RFC3339Nano),
				"tadpResult": map[string]any{
					"typologyResult": []map[string]any{
						{"id": "typology-processor", "cfg": "999-901-902@4.0.0", "result": 200, "workflow": map[string]any{"alertThreshold": 300, "interdictionThreshold": 500}},
					},
				},
			},
			"transaction": map[string]any{
				"TenantId": "DEFAULT",
				"FIToFIPmtSts": map[string]any{
					"GrpHdr":      map[string]any{"MsgId": repMsgID},
					"TxInfAndSts": map[string]any{"OrgnlInstrId": txRep, "OrgnlEndToEndId": repE2E},
				},
			},
		})
		publishLater(repPayload)
		assertFailClosed(t, injTS.URL, agentTok, env.prov.TotalCalls, txRep, mkBody(txRep), "TAZAMA_REPLAYED_RESULT")
	})

	// Subtest 4: Response timeout via paused event-adjudicator, then recovery.
	t.Run("response_timeout_and_recovery", func(t *testing.T) {
		env := newDurableEnv(t, server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000}, false)
		tc, err := tazama.NewClient(tazama.Config{
			Enabled:             true,
			TMSBaseURL:          tmsURL,
			NATSURL:             natsURL,
			HTTPTimeout:         2 * time.Second,
			EvalTimeout:         1500 * time.Millisecond,
			BreakerThreshold:    5,
			BreakerResetTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer tc.Close()
		tc.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)
		ts := newLiveGateway(t, env, tc)
		agentTok, mkBody := setupTx(env, "timeout")

		dockerCmd(t, "pause", "payguard-tazama-event-adjudicator")
		paused := true
		defer func() {
			if paused {
				_ = exec.Command("docker", "unpause", "payguard-tazama-event-adjudicator").Run()
			}
		}()

		txTimeout := "TX_FAIL_TIMEOUT_" + liveNonce()
		assertFailClosed(t, ts.URL, agentTok, env.prov.TotalCalls, txTimeout, mkBody(txTimeout), "TAZAMA_TIMEOUT")

		dockerCmd(t, "unpause", "payguard-tazama-event-adjudicator")
		paused = false
		time.Sleep(1500 * time.Millisecond)

		// Recovery check (fresh client with normal timeout).
		recTC, err := tazama.NewClient(tazama.Config{
			Enabled: true, TMSBaseURL: tmsURL, NATSURL: natsURL,
			HTTPTimeout: 3 * time.Second, EvalTimeout: 6 * time.Second,
			BreakerThreshold: 5, BreakerResetTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("rec NewClient: %v", err)
		}
		defer recTC.Close()
		recTC.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)
		recTS := newLiveGateway(t, env, recTC)
		txRec := "TX_REC_AFTER_TIMEOUT_" + liveNonce()
		st, resp, raw := postJSONAt(t, recTS.URL, http.MethodPost, "/v1/payments/authorize", agentTok, mkBody(txRec))
		if st != http.StatusOK || resp["decision"] != "ALLOW" {
			t.Fatalf("recovery after adjudicator unpause failed (%d): %s", st, raw)
		}
		t.Logf("RECOVERY_AFTER_TIMEOUT_OK tx_id=%s decision=%v", txRec, resp["decision"])
	})

	// Subtest 5: Tazama TMS unavailable via paused container, then recovery.
	t.Run("tms_unavailable_and_recovery", func(t *testing.T) {
		env := newDurableEnv(t, server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000}, false)
		tc, err := tazama.NewClient(tazama.Config{
			Enabled:             true,
			TMSBaseURL:          tmsURL,
			NATSURL:             natsURL,
			HTTPTimeout:         1200 * time.Millisecond,
			EvalTimeout:         2 * time.Second,
			MaxHTTPRetries:      0,
			BreakerThreshold:    5,
			BreakerResetTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer tc.Close()
		ts := newLiveGateway(t, env, tc)
		agentTok, mkBody := setupTx(env, "tmsdown")

		dockerCmd(t, "pause", "payguard-tazama-tms")
		paused := true
		defer func() {
			if paused {
				_ = exec.Command("docker", "unpause", "payguard-tazama-tms").Run()
			}
		}()

		txDown := "TX_FAIL_TMS_DOWN_" + liveNonce()
		assertFailClosed(t, ts.URL, agentTok, env.prov.TotalCalls, txDown, mkBody(txDown), "TAZAMA_UNAVAILABLE")

		dockerCmd(t, "unpause", "payguard-tazama-tms")
		paused = false
		waitHTTP200(t, tmsURL+"/health", 15*time.Second)

		recTC, _ := tazama.NewClient(tazama.Config{
			Enabled: true, TMSBaseURL: tmsURL, NATSURL: natsURL,
			HTTPTimeout: 3 * time.Second, EvalTimeout: 6 * time.Second,
			BreakerThreshold: 5, BreakerResetTimeout: 5 * time.Second,
		})
		defer recTC.Close()
		recTC.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)
		recTS := newLiveGateway(t, env, recTC)
		txRec := "TX_REC_AFTER_TMS_" + liveNonce()
		st, resp, raw := postJSONAt(t, recTS.URL, http.MethodPost, "/v1/payments/authorize", agentTok, mkBody(txRec))
		if st != http.StatusOK || resp["decision"] != "ALLOW" {
			t.Fatalf("recovery after TMS unpause failed (%d): %s", st, raw)
		}
		t.Logf("RECOVERY_AFTER_TMS_OK tx_id=%s decision=%v", txRec, resp["decision"])
	})

	// Subtest 6: NATS unavailable via paused container, then recovery.
	t.Run("nats_unavailable_and_recovery", func(t *testing.T) {
		env := newDurableEnv(t, server.SecurityConfig{RateLimitRPS: 1000, RateLimitBurst: 2000}, false)
		agentTok, mkBody := setupTx(env, "natsdown")

		dockerCmd(t, "pause", "payguard-tazama-nats")
		paused := true
		defer func() {
			if paused {
				_ = exec.Command("docker", "unpause", "payguard-tazama-nats").Run()
			}
		}()

		tc, err := tazama.NewClient(tazama.Config{
			Enabled:             true,
			TMSBaseURL:          tmsURL,
			NATSURL:             natsURL,
			HTTPTimeout:         1200 * time.Millisecond,
			EvalTimeout:         2 * time.Second,
			MaxHTTPRetries:      0,
			BreakerThreshold:    5,
			BreakerResetTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer tc.Close()
		ts := newLiveGateway(t, env, tc)

		txDown := "TX_FAIL_NATS_DOWN_" + liveNonce()
		assertFailClosed(t, ts.URL, agentTok, env.prov.TotalCalls, txDown, mkBody(txDown), "TAZAMA_UNAVAILABLE")

		dockerCmd(t, "unpause", "payguard-tazama-nats")
		paused = false
		waitHTTP200(t, strings.Replace(natsURL, "nats://", "http://", 1)[:strings.LastIndex(strings.Replace(natsURL, "nats://", "http://", 1), ":")]+":8222/healthz", 15*time.Second)
		time.Sleep(1500 * time.Millisecond)

		recTC, _ := tazama.NewClient(tazama.Config{
			Enabled: true, TMSBaseURL: tmsURL, NATSURL: natsURL,
			HTTPTimeout: 3 * time.Second, EvalTimeout: 6 * time.Second,
			BreakerThreshold: 5, BreakerResetTimeout: 5 * time.Second,
		})
		defer recTC.Close()
		recTC.SetReplayChecker(env.repo.HasSeenTazamaEvaluationID)
		recTS := newLiveGateway(t, env, recTC)
		txRec := "TX_REC_AFTER_NATS_" + liveNonce()
		st, resp, raw := postJSONAt(t, recTS.URL, http.MethodPost, "/v1/payments/authorize", agentTok, mkBody(txRec))
		if st != http.StatusOK || resp["decision"] != "ALLOW" {
			t.Fatalf("recovery after NATS unpause failed (%d): %s", st, raw)
		}
		t.Logf("RECOVERY_AFTER_NATS_OK tx_id=%s decision=%v", txRec, resp["decision"])
	})
}
