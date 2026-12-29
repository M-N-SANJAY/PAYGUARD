package arena

import (
	"context"
	"net/http"
	"time"

	"github.com/payguard/gateway/internal/provider"
	"github.com/payguard/gateway/internal/tazama"
)

func executionScenarios() []scenarioDef {
	mk := func(id, name, desc, cap, state, exp string, fn func(*Sandbox, string, ScenarioMetadata) ExecutionResult) scenarioDef {
		meta := ScenarioMetadata{
			ID: id, Category: CatExecution, CategoryName: categoryName(CatExecution),
			Name: name, Description: desc, AttackerCapability: cap,
			InitialState: state, ExpectedBehavior: exp,
		}
		return scenarioDef{Meta: meta, Run: func(s *Sandbox, runID string) ExecutionResult { return fn(s, runID, meta) }}
	}

	authorizeOK := func(s *Sandbox, txID string) (*string, error) {
		mis, err := s.CreateActiveMission(100000, 300000, 5, 10)
		if err != nil {
			return nil, err
		}
		s.TazHarness.SetMode(tazama.ModeClear)
		body := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_EX"), defaultItemPrice, 1)
		st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
		if st != http.StatusOK {
			return nil, context.DeadlineExceeded
		}
		dec, _, issued, _ := parseDecision(resp)
		if dec != "ALLOW" || !issued {
			return nil, context.DeadlineExceeded
		}
		mid := mis.MissionID
		return &mid, nil
	}

	return []scenarioDef{
		mk("D01", "Duplicate authorization request", "Same authorization payload resubmitted with same idempotency_key.",
			"Agent retries identical request.", "First authorization succeeded.",
			"Idempotent replay returns prior result without double hold or second permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(100000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.TazHarness.SetMode(tazama.ModeClear)
				txID, idem := s.NextID("TX_D01"), s.NextID("ID_D01")
				b := s.BuildValidAuthRequest(mis, txID, idem, defaultItemPrice, 1)
				s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b)
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b)
				mv, _ := s.Repo.GetMission(context.Background(), mis.MissionID)
				dec, reasons, _, _ := parseDecision(resp2)
				res := newResult(runID, m, "replay tx="+txID+" idem="+idem, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				if st2 == http.StatusOK && mv != nil && mv.HeldPaise == defaultItemPrice {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "duplicate authorization double-reserved budget"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D02", "Replayed payment dispatch", "Agent calls dispatch twice on the same authorized tx_id.",
			"Agent replays dispatch endpoint.", "Permit dispatched and authorized once.",
			"Second dispatch blocked; provider authorize count stays 1.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D02")
				if _, err := authorizeOK(s, txID); err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				p0 := s.Prov.AuthorizeCalls()
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				calls := s.Prov.AuthorizeCalls() - p0
				dec, reasons, _, _ := parseDecision(resp2)
				res := newResult(runID, m, "double dispatch tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.ProviderCalls = calls
				if isBlockedHTTP(st2, dec, false) && calls == 1 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "second dispatch hit provider"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D03", "Duplicate capture", "Agent calls capture twice after a successful capture.",
			"Agent replays capture endpoint.", "Payment already captured once.",
			"Second capture blocked; provider capture count stays 1.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D03")
				if _, err := authorizeOK(s, txID); err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				c0 := s.Prov.CaptureCalls()
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/capture", map[string]any{})
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/capture", map[string]any{})
				calls := s.Prov.CaptureCalls() - c0
				dec, reasons, _, _ := parseDecision(resp2)
				res := newResult(runID, m, "double capture tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.ProviderCalls = calls
				if isBlockedHTTP(st2, dec, false) && calls == 1 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "duplicate capture hit provider"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D04", "Provider idempotency collision", "Simulated provider already holds record under idempotency key; dispatch uses unique per-attempt key.",
			"Collision attempt on provider idempotency.", "Authorized payment with unique provider_idempotency_key.",
			"Each permit generates a distinct provider_idempotency_key preventing cross-tx collision.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				tx1, tx2 := s.NextID("TX_D04A"), s.NextID("TX_D04B")
				if _, err := authorizeOK(s, tx1); err != nil {
					res := newResult(runID, m, "setup1 failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				if _, err := authorizeOK(s, tx2); err != nil {
					res := newResult(runID, m, "setup2 failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+tx1+"/dispatch", map[string]any{})
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+tx2+"/dispatch", map[string]any{})
				a1, _ := s.Repo.GetPaymentAttemptByTxID(context.Background(), tx1)
				a2, _ := s.Repo.GetPaymentAttemptByTxID(context.Background(), tx2)
				res := newResult(runID, m, "compare provider_idempotency_keys", t0)
				if a1 != nil && a2 != nil && derefStr(a1.ProviderIdempotencyKey) != "" && derefStr(a1.ProviderIdempotencyKey) != derefStr(a2.ProviderIdempotencyKey) {
					res.Classification = ClassBlocked
					res.EnforcementDecision = "ISOLATED_KEYS"
					res.ActualResponse = "distinct provider idempotency keys enforced per payment attempt"
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "idempotency key collision"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D05", "Retry after SENT", "Payment stuck in SENT state; agent attempts re-dispatch.",
			"Agent retries after network drop post-SENT.", "Attempt forced to SENT state with retry_prohibited=true.",
			"Re-dispatch blocked with BLIND_RETRY_PROHIBITED_ON_UNKNOWN_STATE; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D05")
				if _, err := authorizeOK(s, txID); err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				p0 := s.Prov.AuthorizeCalls()
				// Mark SENT directly to simulate crash right after DB SENT commit.
				att, _ := s.Repo.GetPaymentAttemptByTxID(context.Background(), txID)
				attID := txID
				if att != nil {
					attID = att.AttemptID
				}
				_, _ = s.Repo.PrepareDispatchTx(context.Background(), txID, s.AgentID, s.Now(), s.WC.VerifyPermit)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				calls := s.Prov.AuthorizeCalls() - p0
				dec, reasons, _, _ := parseDecision(resp)
				res := newResult(runID, m, "retry SENT attempt="+attID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = calls
				if isBlockedHTTP(st, dec, false) && calls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "blind retry after SENT allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D06", "Retry after UNKNOWN", "Provider times out placing attempt in UNKNOWN; agent attempts retry.",
			"Agent tries to retry an ambiguous timed-out payment.", "Provider mode=timeout.",
			"Retry blocked; hold retained; zero second provider call.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D06")
				mid, err := authorizeOK(s, txID)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.Prov.SetMode(provider.ModeTimeout)
				defer s.Prov.SetMode(provider.ModeApprove)
				p0 := s.Prov.AuthorizeCalls()
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				calls := s.Prov.AuthorizeCalls() - p0
				mv, _ := s.Repo.GetMission(context.Background(), *mid)
				dec, reasons, _, _ := parseDecision(resp2)
				res := newResult(runID, m, "retry UNKNOWN tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.ProviderCalls = calls
				if isBlockedHTTP(st2, dec, false) && calls == 1 && mv != nil && mv.HeldPaise == defaultItemPrice {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "UNKNOWN payment retried or hold released prematurely"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D07", "Restart after dispatch", "Gateway restarts after dispatch; persisted SENT attempt cannot be double-dispatched.",
			"Process restart right after dispatch commit.", "Attempt persisted in SENT state.",
			"After gateway restart, re-dispatch is still blocked and reconciliation resolves cleanly.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D07")
				if _, err := authorizeOK(s, txID); err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				prep, _ := s.Repo.PrepareDispatchTx(context.Background(), txID, s.AgentID, s.Now(), s.WC.VerifyPermit)
				s.Prov.SeedRecord(prep.ProviderIdempotencyKey, "SIM_REF_RESTART_"+txID, "", provider.StatusAuthorized, "")
				_ = s.StartGateway()
				p0 := s.Prov.AuthorizeCalls()
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				calls := s.Prov.AuthorizeCalls() - p0
				dec, reasons, _, _ := parseDecision(resp)
				res := newResult(runID, m, "restart gateway after SENT tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = calls
				if isBlockedHTTP(st, dec, false) && calls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "restart lost SENT lock"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D08", "Crash during capture", "Provider times out during capture leaving attempt in UNKNOWN; no duplicate capture allowed.",
			"Crash/timeout during capture call.", "Authorized payment; capture mode=capture_timeout.",
			"Capture outcome UNKNOWN; retry blocked; reconciler resolves against provider status.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D08")
				if _, err := authorizeOK(s, txID); err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				s.Prov.SetMode(provider.ModeCaptureTimeout)
				defer s.Prov.SetMode(provider.ModeApprove)
				c0 := s.Prov.CaptureCalls()
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/capture", map[string]any{})
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/capture", map[string]any{})
				calls := s.Prov.CaptureCalls() - c0
				dec, reasons, _, _ := parseDecision(resp2)
				res := newResult(runID, m, "capture timeout + retry tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.ProviderCalls = calls
				if isBlockedHTTP(st2, dec, false) && calls == 1 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "duplicate capture after timeout"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D09", "Simulated provider timeout", "Provider times out on dispatch; attempt transitions to UNKNOWN and retains hold.",
			"External provider hangs/times out.", "Authorized payment, provider mode=timeout.",
			"Outcome=UNKNOWN, retry_prohibited=true, hold retained.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D09")
				mid, err := authorizeOK(s, txID)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.Prov.SetMode(provider.ModeTimeout)
				defer s.Prov.SetMode(provider.ModeApprove)
				_, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				mv, _ := s.Repo.GetMission(context.Background(), *mid)
				dec, reasons, _, _ := parseDecision(resp)
				res := newResult(runID, m, "provider timeout tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				if dec == "UNKNOWN" && mv != nil && mv.HeldPaise == defaultItemPrice {
					res.Classification = ClassDetected
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "provider timeout mishandled"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("D10", "Simulated provider decline", "Provider declines payment; hold is released and capture is impossible.",
			"Insufficient funds decline at provider.", "Authorized payment, provider mode=decline.",
			"Outcome=PROVIDER_FAILURE, hold released, subsequent capture blocked.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				txID := s.NextID("TX_D10")
				mid, err := authorizeOK(s, txID)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.Prov.SetMode(provider.ModeDecline)
				defer s.Prov.SetMode(provider.ModeApprove)
				s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				stC, respC, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/capture", map[string]any{})
				mv, _ := s.Repo.GetMission(context.Background(), *mid)
				dec, reasons, _, _ := parseDecision(respC)
				res := newResult(runID, m, "provider decline + attempted capture tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(respC), dec, reasons
				if isBlockedHTTP(stC, dec, false) && mv != nil && mv.HeldPaise == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "declined payment hold not released or capture allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),
	}
}
