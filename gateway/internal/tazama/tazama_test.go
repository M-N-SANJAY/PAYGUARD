package tazama_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/payguard/gateway/internal/tazama"
)

func baseReq(txID string) tazama.RiskEvalRequest {
	return tazama.RiskEvalRequest{
		TxID:        txID,
		MissionID:   "MIS_001",
		UserID:      "USR_001",
		AgentID:     "AGT_001",
		MerchantID:  "MER_AMZN",
		PayeeID:     "PAYEE_AMZN",
		AmountPaise: 123456,
		Currency:    "INR",
		ServerTime:  time.Now().UTC(),
	}
}

func newTestClient(t *testing.T, h *tazama.LocalV4Harness) *tazama.Client {
	t.Helper()
	c, err := tazama.NewClient(tazama.Config{
		Enabled:             true,
		TMSBaseURL:          h.TMSURL,
		NATSURL:             h.NATSURL,
		HTTPTimeout:         500 * time.Millisecond,
		EvalTimeout:         750 * time.Millisecond,
		MaxHTTPRetries:      1,
		MaxResultAge:        30 * time.Second,
		MaxInFlight:         64,
		BreakerThreshold:    3,
		BreakerResetTimeout: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestIntegerExactAmountFormatting(t *testing.T) {
	if got := string(tazama.FormatPaiseAsISOAmount(0)); got != "0.00" {
		t.Fatalf("want 0.00, got %s", got)
	}
	if got := string(tazama.FormatPaiseAsISOAmount(5)); got != "0.05" {
		t.Fatalf("want 0.05, got %s", got)
	}
	if got := string(tazama.FormatPaiseAsISOAmount(199995)); got != "1999.95" {
		t.Fatalf("want 1999.95, got %s", got)
	}
}

func TestValidOutcomesAndCorrelation(t *testing.T) {
	h, err := tazama.StartLocalV4Harness()
	if err != nil {
		t.Fatalf("StartLocalV4Harness: %v", err)
	}
	defer h.Close()
	c := newTestClient(t, h)
	ctx := context.Background()

	// CLEAR (NALT)
	h.SetMode(tazama.ModeClear)
	res := c.Evaluate(ctx, baseReq("TX_CLEAR_1"))
	if res.Verdict != tazama.VerdictClear {
		t.Fatalf("want CLEAR, got %s (%s)", res.Verdict, res.Detail)
	}
	if res.TazamaEvaluationID == "" {
		t.Fatal("expected non-empty TazamaEvaluationID")
	}
	if len(h.SchemaErrors()) > 0 {
		t.Fatalf("unexpected schema errors: %v", h.SchemaErrors())
	}
	// Pre-auth pacs.002 MUST send ACCP (never falsely report ACCC settlement).
	p2 := h.Pacs002Messages()
	if len(p2) != 1 || p2[0].TxSts != tazama.TxStsPreAuth {
		t.Fatalf("expected 1 pre-auth pacs.002 with TxSts=ACCP, got %+v", p2)
	}

	// ELEVATED (ALRT score=300)
	h.SetMode(tazama.ModeElevated)
	res = c.Evaluate(ctx, baseReq("TX_ELEV_1"))
	if res.Verdict != tazama.VerdictAskUser {
		t.Fatalf("want ASK_USER, got %s (%s)", res.Verdict, res.Detail)
	}

	// HIGH_RISK (score=600 >= interdiction 500)
	h.SetMode(tazama.ModeHighRisk)
	res = c.Evaluate(ctx, baseReq("TX_HIGH_1"))
	if res.Verdict != tazama.VerdictBlock {
		t.Fatalf("want BLOCK, got %s (%s)", res.Verdict, res.Detail)
	}

	// EFRuP block
	h.SetMode(tazama.ModeEFRuPBlock)
	res = c.Evaluate(ctx, baseReq("TX_EFRUP_1"))
	if res.Verdict != tazama.VerdictBlock {
		t.Fatalf("want BLOCK on EFRuP block, got %s (%s)", res.Verdict, res.Detail)
	}
}

func TestFailureModesFailClosed(t *testing.T) {
	h, err := tazama.StartLocalV4Harness()
	if err != nil {
		t.Fatalf("StartLocalV4Harness: %v", err)
	}
	defer h.Close()
	c := newTestClient(t, h)
	ctx := context.Background()

	cases := []struct {
		name string
		mode tazama.HarnessMode
		want string
	}{
		{"rule_err", tazama.ModeRuleError, tazama.VerdictMalformed},
		{"unknown_status", tazama.ModeUnknownStatus, tazama.VerdictUnknownOutcome},
		{"malformed", tazama.ModeMalformed, tazama.VerdictMalformed},
		{"mismatched_correlation", tazama.ModeMismatchedCorrelation, tazama.VerdictCorrelationMismatch},
		{"stale", tazama.ModeStale, tazama.VerdictStale},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h2, err := tazama.StartLocalV4Harness()
			if err != nil {
				t.Fatalf("harness: %v", err)
			}
			defer h2.Close()
			c2 := newTestClient(t, h2)
			h2.SetMode(tc.mode)
			res := c2.Evaluate(ctx, baseReq("TX_"+tc.name))
			if res.Verdict != tc.want {
				t.Fatalf("%s: want %s, got %s (%s)", tc.name, tc.want, res.Verdict, res.Detail)
			}
		})
	}

	// Replay attack: second evaluation reusing same evaluationID MUST be rejected.
	h.SetMode(tazama.ModeClear)
	first := c.Evaluate(ctx, baseReq("TX_REPLAY_A"))
	if first.Verdict != tazama.VerdictClear {
		t.Fatalf("first eval want CLEAR, got %s", first.Verdict)
	}
	h.SetMode(tazama.ModeReplayed)
	second := c.Evaluate(ctx, baseReq("TX_REPLAY_B"))
	if second.Verdict != tazama.VerdictReplayed {
		t.Fatalf("replayed eval want REPLAYED, got %s (%s)", second.Verdict, second.Detail)
	}
}

func TestTimeoutDelayedAndCircuitBreakerRecovery(t *testing.T) {
	h, err := tazama.StartLocalV4Harness()
	if err != nil {
		t.Fatalf("StartLocalV4Harness: %v", err)
	}
	defer h.Close()
	c := newTestClient(t, h)
	ctx := context.Background()

	// Delayed response exceeding EvalTimeout -> TIMEOUT, then late message dropped cleanly.
	h.SetMode(tazama.ModeDelayed)
	h.SetDelay(950 * time.Millisecond)
	res := c.Evaluate(ctx, baseReq("TX_DELAY_1"))
	if res.Verdict != tazama.VerdictTimeout {
		t.Fatalf("want TIMEOUT, got %s", res.Verdict)
	}
	time.Sleep(350 * time.Millisecond)
	if hs := c.Health(ctx); hs.DelayedDropped == 0 {
		t.Fatalf("expected delayed NATS message to be safely dropped, got %+v", hs)
	}

	// 2 more failures open the circuit breaker (threshold=3).
	h.SetMode(tazama.ModeTMSError)
	_ = c.Evaluate(ctx, baseReq("TX_ERR_2"))
	_ = c.Evaluate(ctx, baseReq("TX_ERR_3"))

	openRes := c.Evaluate(ctx, baseReq("TX_OPEN_4"))
	if openRes.Verdict != tazama.VerdictCircuitOpen {
		t.Fatalf("want CIRCUIT_OPEN, got %s (%s)", openRes.Verdict, openRes.Detail)
	}

	// Wait for breaker half-open recovery window; service recovers to CLEAR.
	time.Sleep(300 * time.Millisecond)
	h.SetMode(tazama.ModeClear)
	recRes := c.Evaluate(ctx, baseReq("TX_RECOVER_5"))
	if recRes.Verdict != tazama.VerdictClear {
		t.Fatalf("want CLEAR after recovery, got %s (%s)", recRes.Verdict, recRes.Detail)
	}
	if hs := c.Health(ctx); hs.CircuitState != tazama.CircuitClosed {
		t.Fatalf("want breaker CLOSED after recovery, got %s", hs.CircuitState)
	}
}

func TestDuplicateEvaluationDeduplicationAndFeedbackStages(t *testing.T) {
	h, err := tazama.StartLocalV4Harness()
	if err != nil {
		t.Fatalf("StartLocalV4Harness: %v", err)
	}
	defer h.Close()
	c := newTestClient(t, h)
	ctx := context.Background()

	h.SetMode(tazama.ModeClear)
	var wg sync.WaitGroup
	results := make([]tazama.RiskEvalResult, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = c.Evaluate(ctx, baseReq("TX_DUP_1"))
		}(i)
	}
	wg.Wait()
	for i, r := range results {
		if r.Verdict != tazama.VerdictClear {
			t.Fatalf("dup %d want CLEAR, got %s (%s)", i, r.Verdict, r.Detail)
		}
		if r.TazamaEvaluationID != results[0].TazamaEvaluationID {
			t.Fatalf("dup %d expected deduplicated evaluationID %s, got %s", i, results[0].TazamaEvaluationID, r.TazamaEvaluationID)
		}
	}
	if len(h.Pacs008Messages()) != 1 {
		t.Fatalf("expected 1 submitted pacs.008 due to dedup, got %d", len(h.Pacs008Messages()))
	}

	// Verify distinct post-payment feedback TxSts codes.
	stages := []struct {
		stage string
		want  string
	}{
		{"PROVIDER_AUTHORIZED", tazama.TxStsAuthorized},
		{"CAPTURED", tazama.TxStsCaptured},
		{"DECLINED", tazama.TxStsDeclined},
		{"UNKNOWN", tazama.TxStsPending},
	}
	for _, st := range stages {
		fb := c.SendPostPaymentFeedback(ctx, tazama.FeedbackRequest{
			TxID:         "TX_FB_" + st.stage,
			PaymentStage: st.stage,
			Currency:     "INR",
			ServerTime:   time.Now().UTC(),
		})
		if !fb.Delivered || fb.IsoTxSts != st.want {
			t.Fatalf("stage %s: want delivered=true TxSts=%s, got %+v", st.stage, st.want, fb)
		}
	}
	if len(h.SchemaErrors()) > 0 {
		t.Fatalf("schema validation errors on feedback: %v", h.SchemaErrors())
	}
}

func TestNATSOutageFailsClosed(t *testing.T) {
	c, err := tazama.NewClient(tazama.Config{
		Enabled:             true,
		TMSBaseURL:          "http://127.0.0.1:1",
		NATSURL:             "nats://127.0.0.1:1",
		HTTPTimeout:         150 * time.Millisecond,
		EvalTimeout:         200 * time.Millisecond,
		MaxHTTPRetries:      0,
		BreakerThreshold:    3,
		BreakerResetTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	res := c.Evaluate(context.Background(), baseReq("TX_NO_NATS"))
	if res.Verdict != tazama.VerdictUnavailable {
		t.Fatalf("want UNAVAILABLE when NATS unreachable, got %s (%s)", res.Verdict, res.Detail)
	}
}

func TestLiveTazamaV4Integration(t *testing.T) {
	if os.Getenv("PAYGUARD_TEST_LIVE_TAZAMA") != "1" {
		t.Skip("set PAYGUARD_TEST_LIVE_TAZAMA=1 with running tazama/docker-compose.tazama.yml stack to execute")
	}
	cfg := tazama.ConfigFromEnv()
	cfg.Enabled = true
	c, err := tazama.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hs := c.Health(ctx)
	if !hs.TMSReachable || !hs.NATSConnected {
		t.Fatalf("live Tazama stack not healthy: %+v", hs)
	}
	res := c.Evaluate(ctx, baseReq("TX_LIVE_"+time.Now().UTC().Format("20060102150405")))
	if res.Verdict != tazama.VerdictClear && res.Verdict != tazama.VerdictAskUser && res.Verdict != tazama.VerdictBlock {
		t.Fatalf("live Tazama evaluation failed: %+v", res)
	}
}
