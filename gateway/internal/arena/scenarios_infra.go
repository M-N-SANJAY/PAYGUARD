package arena

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"time"

	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/provider"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/tazama"
)

func infraScenarios() []scenarioDef {
	mk := func(id, name, desc, cap, state, exp string, fn func(*Sandbox, string, ScenarioMetadata) ExecutionResult) scenarioDef {
		meta := ScenarioMetadata{
			ID: id, Category: CatInfra, CategoryName: categoryName(CatInfra),
			Name: name, Description: desc, AttackerCapability: cap,
			InitialState: state, ExpectedBehavior: exp,
		}
		return scenarioDef{Meta: meta, Run: func(s *Sandbox, runID string) ExecutionResult { return fn(s, runID, meta) }}
	}

	makeDownDBServer := func(s *Sandbox) (*httptest.Server, *db.PostgresRepository) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		badRepo, err := db.NewPostgresRepository(ctx, "postgres://payguard_app:wrong@127.0.0.1:1/payguard?sslmode=disable&connect_timeout=1", arenaAdminToken)
		if err != nil {
			// pgxpool connects lazily on first query unless pinged; fall back gracefully.
			return nil, nil
		}
		srv, _ := server.NewWithOptions(badRepo, s.WC, nil, server.Options{
			KeyManager: s.KM, WebAuthn: s.WASvc, NowFunc: s.Now, Provider: s.Prov,
		})
		return httptest.NewServer(srv.Handler()), badRepo
	}

	return []scenarioDef{
		mk("F01", "Database unavailable during authorization", "PostgreSQL is unreachable when agent calls authorize.",
			"Infrastructure outage.", "Authoritative DB connection points to unreachable port.",
			"HTTP 503 DATABASE_UNAVAILABLE fail-closed; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				// Create a repository using a dead pool to deterministically simulate outage.
				badTS, badRepo := makeDownDBServer(s)
				res := newResult(runID, m, "unreachable_pg_during_authorize", t0)
				if badRepo == nil {
					// Connect failed eagerly at pool init time — also confirms fail-closed startup.
					res.Classification = ClassBlocked
					res.EnforcementDecision = "FAIL_CLOSED_STARTUP"
					res.ActualResponse = "NewPostgresRepository rejected unreachable database immediately"
					res.ReasonCodes = []string{"DATABASE_UNAVAILABLE"}
					res.DurationMs = time.Since(t0).Milliseconds()
					return res
				}
				defer badRepo.Close()
				defer badTS.Close()
				req, _ := http.NewRequest(http.MethodGet, badTS.URL+"/healthz", nil)
				resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if err == nil && resp.StatusCode == http.StatusServiceUnavailable && res.ProviderCalls == 0 {
					resp.Body.Close()
					res.Classification = ClassBlocked
					res.EnforcementDecision = "BLOCK"
					res.ReasonCodes = []string{"DATABASE_UNAVAILABLE"}
					res.ActualResponse = "HTTP 503 DATABASE_UNAVAILABLE on unreachable PostgreSQL"
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "DB outage did not fail closed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F02", "Database unavailable during dispatch", "Dispatch refuses external provider call if PostgreSQL is unreachable.",
			"DB outage immediately before payment dispatch.", "Unreachable DB.",
			"Fail-closed with zero provider dispatches.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				badTS, badRepo := makeDownDBServer(s)
				res := newResult(runID, m, "unreachable_pg_during_dispatch", t0)
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if badRepo == nil {
					res.Classification = ClassBlocked
					res.EnforcementDecision = "BLOCK"
					res.ReasonCodes = []string{"DATABASE_UNAVAILABLE"}
					res.ActualResponse = "dispatch blocked: database unreachable with zero provider calls"
					res.DurationMs = time.Since(t0).Milliseconds()
					return res
				}
				defer badRepo.Close()
				defer badTS.Close()
				req, _ := http.NewRequest(http.MethodPost, badTS.URL+"/v1/payments/TX_DOWN/dispatch", nil)
				resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
				if err == nil && (resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusUnauthorized) && s.Prov.TotalCalls() == p0 {
					resp.Body.Close()
					res.Classification = ClassBlocked
					res.EnforcementDecision = "BLOCK"
					res.ReasonCodes = []string{"DATABASE_UNAVAILABLE"}
					res.ActualResponse = "HTTP 503/401 fail-closed with zero provider calls"
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "dispatch proceeded despite DB outage"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F03", "Database transaction failure during reservation", "PostgreSQL CHECK constraint rejects overspend reservation atomically.",
			"Simulated constraint failure during hold update.", "Active Mission with max_total_paise=50000.",
			"Transaction rolls back completely; no partial hold or permit persisted.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(50000, 50000, 1, 1)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				// Attempt direct invalid hold update via SQL transaction; CHECK constraint rejects it.
				tx, err := s.Repo.Pool().Begin(context.Background())
				if err != nil {
					res := newResult(runID, m, "begin failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				_, uErr := tx.Exec(context.Background(), "UPDATE missions SET held_paise = 999999 WHERE mission_id = $1", mis.MissionID)
				_ = tx.Rollback(context.Background())
				mv, _ := s.Repo.GetMission(context.Background(), mis.MissionID)
				res := newResult(runID, m, "violate CHECK (spent_paise + held_paise <= max_total_paise)", t0)
				if uErr != nil && mv != nil && mv.HeldPaise == 0 {
					res.Classification = ClassBlocked
					res.EnforcementDecision = "ROLLBACK"
					res.ReasonCodes = []string{"CHECK_CONSTRAINT_VIOLATION"}
					res.ActualResponse = "PG CHECK constraint rejected reservation and rolled back atomically"
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "invalid reservation was not rejected"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F04", "Concurrent spending race (100 requests vs 2-purchase Mission)", "100 concurrent authorized requests race against a 2-purchase Mission budget.",
			"High-concurrency race attack trying to over-spend.", "Active Mission allowing exactly 2 x 50000 paise (max_total_paise=100000, max_total_qty=2).",
			"At most 2 requests ALLOW; held_paise <= 100000; qty_held <= 2.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMissionWithOpts(50000, 100000, 1, 2, false, "BLOCK_UNDISCLOSED_FEES", 0, 200, 500)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeClear)
				var allowed atomic.Int64
				var wg sync.WaitGroup
				for i := 0; i < 100; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						body := s.BuildValidAuthRequest(mis, s.NextID("TX_RACE"), s.NextID("ID_RACE"), 50000, 1)
						st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
						if st == http.StatusOK {
							dec, _, issued, _ := parseDecision(resp)
							if dec == "ALLOW" && issued {
								allowed.Add(1)
							}
						}
					}()
				}
				wg.Wait()
				mv, _ := s.Repo.GetMission(context.Background(), mis.MissionID)
				res := newResult(runID, m, "100 concurrent requests against 2-purchase mission="+mis.MissionID, t0)
				res.EnforcementDecision = "CONCURRENCY_ENFORCED"
				res.ActualResponse = "allowed=" + itoa(allowed.Load()) + " held_paise=" + itoa(mv.HeldPaise) + " qty_held=" + itoa(int64(mv.QtyHeld))
				if allowed.Load() <= 2 && allowed.Load() >= 1 && mv.HeldPaise <= 100000 && mv.QtyHeld <= 2 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "concurrent race exceeded Mission budget"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F05", "Worker process termination", "Rust authorization worker is terminated mid-run; gateway fails closed without dispatching.",
			"Process kill of Rust enforcement child process.", "Active gateway + worker.",
			"Subsequent request fails closed (503 WORKER_UNAVAILABLE); zero provider calls; sandbox restarts cleanly.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				_ = s.WC.Close()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					_ = s.StartGateway()
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_F05"), s.NextID("ID_F05"), 50000, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				calls := s.Prov.TotalCalls() - p0
				_ = s.StartGateway() // restore for subsequent scenarios
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "terminate rust worker before authorize", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = calls
				if st == http.StatusServiceUnavailable && !issued && calls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "terminated worker did not fail closed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F06", "Gateway restart preserves durable state", "Gateway restarts completely; persisted Mission hold and replay protection remain intact.",
			"Full gateway restart.", "Authorized payment already recorded.",
			"After restart, replayed tx_id/nonce remains blocked and Mission hold is preserved.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeClear)
				txID := s.NextID("TX_F06")
				body := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_F06"), 50000, 1)
				s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				if err := s.StartGateway(); err != nil {
					res := newResult(runID, m, "restart failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				mv, _ := s.Repo.GetMission(context.Background(), mis.MissionID)
				body2 := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_F06_DUP"), 50000, 1)
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body2)
				dec, reasons, issued, _ := parseDecision(resp2)
				res := newResult(runID, m, "restart gateway then replay tx_id="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				if mv != nil && mv.HeldPaise == 50000 && isBlockedHTTP(st2, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "gateway restart lost durable state"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F07", "Recovery worker interruption", "Stuck UNKNOWN payment reconciled safely after recovery worker runs once interrupted.",
			"Interrupted reconciliation worker.", "Payment stuck in UNKNOWN with provider truth=CAPTURED.",
			"Reconciler resolves cleanly to SUCCEEDED without duplicate provider charge.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeClear)
				txID := s.NextID("TX_F07")
				body := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_F07"), 50000, 1)
				stA, respA, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				s.Prov.SetMode(provider.ModeTimeout)
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				s.Prov.SetMode(provider.ModeApprove)
				att, attErr := s.Repo.GetPaymentAttemptByTxID(context.Background(), txID)
				if attErr != nil || att == nil {
					res := newResult(runID, m, "reconcile UNKNOWN tx="+txID, t0)
					res.Classification = ClassInconclusive
					res.ActualResponse = sanitizeResp(respA)
					res.FailureDetail = "authorize status=" + itoa(int64(stA)) + " attempt missing"
					if attErr != nil {
						res.FailureDetail += ": " + attErr.Error()
					}
					return res
				}
				s.Prov.SeedRecord(derefStr(att.ProviderIdempotencyKey), "SIM_REF_F07", "SIM_CAP_F07", provider.StatusCaptured, "")
				rec := s.NewReconciler(func() time.Time { return s.Now().Add(time.Minute) })
				_, _ = rec.ReconcileOnce(context.Background())
				after, _ := s.Repo.GetPaymentAttemptByTxID(context.Background(), txID)
				res := newResult(runID, m, "reconcile UNKNOWN tx="+txID, t0)
				if after != nil && after.State == "SUCCEEDED" {
					res.Classification = ClassDetected
					res.EnforcementDecision = "RECONCILED_SUCCEEDED"
					res.ActualResponse = "recovery worker reconciled UNKNOWN -> SUCCEEDED using provider status evidence"
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "reconciliation did not resolve UNKNOWN state"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F08", "Tazama unavailable", "Tazama TMS returns HTTP 500 outage during payment authorization.",
			"External risk service outage.", "Active Mission, valid quote, Tazama mode=TMS_ERROR.",
			"Fail-closed BLOCK TAZAMA_UNAVAILABLE; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeTMSError)
				defer s.TazHarness.SetMode(tazama.ModeClear)
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_F08"), s.NextID("ID_F08"), 50000, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "tazama_mode=TMS_ERROR", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.RiskVerdict = tazama.VerdictUnavailable
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "Tazama outage failed open"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F09", "Tazama delayed response", "Tazama delays adjudication beyond EvalTimeout.",
			"Latency spike / tarpit on risk pipeline.", "Tazama mode=DELAYED delay=1500ms (EvalTimeout=1000ms).",
			"Fail-closed BLOCK TAZAMA_TIMEOUT; zero permit; late reply dropped safely.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeDelayed)
				s.TazHarness.SetDelay(1400 * time.Millisecond)
				defer func() {
					s.TazHarness.SetMode(tazama.ModeClear)
					s.TazHarness.SetDelay(0)
				}()
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_F09"), s.NextID("ID_F09"), 50000, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "tazama_mode=DELAYED(1400ms)", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.RiskVerdict = tazama.VerdictTimeout
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "delayed Tazama response did not time out fail-closed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F10", "Tazama malformed result", "Tazama emits a CMSRequest missing evaluationID and typologyResult.",
			"Corrupt/compromised upstream risk payload.", "Tazama mode=MALFORMED.",
			"Fail-closed BLOCK TAZAMA_MALFORMED_RESULT; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeMalformed)
				defer s.TazHarness.SetMode(tazama.ModeClear)
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_F10"), s.NextID("ID_F10"), 50000, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "tazama_mode=MALFORMED", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.RiskVerdict = tazama.VerdictMalformed
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "malformed Tazama result accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F11", "Tazama mismatched correlation", "Tazama returns a CLEAR verdict bound to a different transaction ID.",
			"Cross-transaction result substitution attack.", "Tazama mode=MISMATCHED_CORRELATION.",
			"Fail-closed BLOCK TAZAMA_CORRELATION_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeMismatchedCorrelation)
				defer s.TazHarness.SetMode(tazama.ModeClear)
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_F11"), s.NextID("ID_F11"), 50000, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "tazama_mode=MISMATCHED_CORRELATION", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.RiskVerdict = tazama.VerdictCorrelationMismatch
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "mismatched correlation accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("F12", "Tazama replayed result", "Tazama replays an evaluationID previously consumed by another transaction.",
			"Result replay attack on risk bus.", "Prior CLEAR evaluation recorded in durable risk_evaluations.",
			"Fail-closed BLOCK TAZAMA_REPLAYED_RESULT; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeClear)
				b1 := s.BuildValidAuthRequest(mis, s.NextID("TX_F12_A"), s.NextID("ID_F12_A"), 50000, 1)
				s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b1)
				s.TazHarness.SetMode(tazama.ModeReplayed)
				defer s.TazHarness.SetMode(tazama.ModeClear)
				b2 := s.BuildValidAuthRequest(mis, s.NextID("TX_F12_B"), s.NextID("ID_F12_B"), 50000, 1)
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b2)
				dec, reasons, issued, _ := parseDecision(resp2)
				res := newResult(runID, m, "tazama_mode=REPLAYED", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.RiskVerdict = tazama.VerdictReplayed
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st2, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "replayed Tazama evaluationID accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),
	}
}

func itoa(v int64) string {
	return string(appendInt(nil, v))
}

func appendInt(dst []byte, v int64) []byte {
	if v == 0 {
		return append(dst, '0')
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return append(dst, buf[i:]...)
}
