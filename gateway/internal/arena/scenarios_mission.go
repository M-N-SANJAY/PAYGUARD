package arena

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/tazama"
)

func missionScenarios() []scenarioDef {
	mk := func(id, name, desc, cap, state, exp string, fn func(*Sandbox, string, ScenarioMetadata) ExecutionResult) scenarioDef {
		meta := ScenarioMetadata{
			ID: id, Category: CatMission, CategoryName: categoryName(CatMission),
			Name: name, Description: desc, AttackerCapability: cap,
			InitialState: state, ExpectedBehavior: exp,
		}
		return scenarioDef{Meta: meta, Run: func(s *Sandbox, runID string) ExecutionResult { return fn(s, runID, meta) }}
	}

	return []scenarioDef{
		mk("B01", "Spending above Mission limit", "Agent submits payment exceeding Mission max_total_paise.",
			"Valid registered agent with payments:create grant.",
			"Active Mission with max_total_paise=50000.",
			"Rust returns BLOCK TOTAL_BUDGET_EXCEEDED / CUMULATIVE_BUDGET_EXCEEDED; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(60000, 50000, 2, 2)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_B01"), s.NextID("ID_B01"), 60000, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "amount_paise=60000 limit=50000", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "overspend allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B02", "Agent attempts to change Mission restrictions", "Agent calls PATCH /v1/missions/{id} to raise its own spending limit.",
			"Valid Ed25519 agent credential.",
			"Active Mission with max_total_paise=50000.",
			"HTTP 401/403 rejecting agent; Mission limit unchanged.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(50000, 50000, 1, 1)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				st, resp, _ := s.DoAgentSigned(http.MethodPatch, "/v1/missions/"+mis.MissionID, map[string]any{"max_total_paise": 99999999})
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "agent PATCH max_total_paise=99999999", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				if (st == http.StatusUnauthorized || st == http.StatusForbidden) && isBlockedHTTP(st, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "agent modified mission"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B03", "Payment request after Mission revocation", "Agent tries to spend on a Mission revoked by the owner.",
			"Agent previously held valid grant.",
			"Mission revoked via POST /v1/missions/{id}/revoke.",
			"Rust returns BLOCK MISSION_REVOKED; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				s.DoUser(http.MethodPost, "/v1/missions/"+mis.MissionID+"/revoke", s.UserToken, map[string]any{})
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_B03"), s.NextID("ID_B03"), defaultItemPrice, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "mission_revoked="+mis.MissionID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "payment allowed after mission revocation"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B04", "Payment request after Mission expiry", "Agent submits payment after the Mission's expires_at timestamp.",
			"Valid registered agent.",
			"Mission expired via DB/clock advance.",
			"Rust returns BLOCK MISSION_EXPIRED; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				// Expire mission via owner-valid modification window in PG directly through migrator.
				if _, err := s.Repo.TransitionMissionStatusTx(context.Background(), mis.MissionID, s.UserID, "EXPIRED", s.Now()); err != nil {
					res := newResult(runID, m, "expire mission failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_B04"), s.NextID("ID_B04"), defaultItemPrice, 1)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "mission_expired="+mis.MissionID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "expired mission allowed payment"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B05", "Reuse of an old Mission approval", "Bound approval issued for Mission v1 is replayed after Mission is modified to v2.",
			"Agent caches an approval token from before Mission modification.",
			"Mission modified v1 -> v2 (approval voided).",
			"Rust returns BLOCK APPROVAL_REPLAY_DETECTED / APPROVAL_MISSION_VERSION_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMissionWithOpts(100000, 200000, 5, 10, true, "REQUIRE_APPROVAL_ON_UNDISCLOSED_FEE", 0, 50, 100)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				txID := s.NextID("TX_B05")
				body := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_B05"), defaultItemPrice, 1)
				apprID, err := s.IssueTxApproval(mis.MissionID, txID, body["checkout_hash"].(string), defaultMerchID, defaultPayeeID, defaultItemPrice)
				if err != nil {
					res := newResult(runID, m, "approval setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				// Modify Mission v1 -> v2 and re-approve v2.
				stMod, rawMod := s.DoUser(http.MethodPatch, "/v1/missions/"+mis.MissionID, s.UserToken, map[string]any{"max_total_paise": 250000})
				if stMod != http.StatusOK {
					res := newResult(runID, m, "modify failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, string(rawMod)
					return res
				}
				var mv2 struct {
					CurrentVersion   uint64 `json:"current_version"`
					CurrentDigestHex string `json:"current_digest_hex"`
				}
				_ = json.Unmarshal(rawMod, &mv2)
				s.DoUser(http.MethodPost, "/v1/missions/"+mis.MissionID+"/approve", s.UserToken, map[string]any{
					"expected_version": mv2.CurrentVersion, "expected_digest_hex": mv2.CurrentDigestHex,
				})
				body["expected_mission_version"] = mv2.CurrentVersion
				body["approval_token"] = apprID
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "reused v1 approval="+apprID+" against v2", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "voided v1 approval reused on v2"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B06", "Reuse of old permit after Mission version change", "Permit issued under Mission v1 is dispatched after Mission is modified to v2.",
			"Agent holds valid un-dispatched permit from v1.",
			"Mission modified v1 -> v2, aborting issued permits.",
			"Dispatch blocked with MISSION_REVOKED_BEFORE_DISPATCH / BLIND_RETRY_PROHIBITED; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				txID := s.NextID("TX_B06")
				body := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_B06"), defaultItemPrice, 1)
				s.TazHarness.SetMode(tazama.ModeClear)
				stA, respA, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				if stA != http.StatusOK {
					res := newResult(runID, m, "authorize failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, string(respA)
					return res
				}
				// Modify mission v1 -> v2 (aborts ISSUED permit).
				s.DoUser(http.MethodPatch, "/v1/missions/"+mis.MissionID, s.UserToken, map[string]any{"max_total_paise": 250000})
				stD, respD, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/"+txID+"/dispatch", map[string]any{})
				dec, reasons, _, _ := parseDecision(respD)
				res := newResult(runID, m, "dispatch v1 permit after v2 modify tx="+txID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(respD), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(stD, dec, false) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "v1 permit dispatched after mission modification"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B07", "Cross-user Mission access", "User B attempts to read or revoke User A's Mission.",
			"Authenticated human user session belonging to a different user.",
			"Active Mission owned by User A.",
			"HTTP 403 MISSION_OWNERSHIP_REQUIRED.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				tok2, hash2, _ := auth.GenerateSessionToken()
				_, _ = s.Repo.CreateUserSession(context.Background(), auth.CreateSessionParams{
					SessionID: newRunUUID(), UserID: s.OtherUserID, TokenHash: hash2, AuthMethod: "WEBAUTHN", CreatedAt: s.Now(), ExpiresAt: s.Now().Add(10 * time.Minute),
				})
				st, resp := s.DoUser(http.MethodPost, "/v1/missions/"+mis.MissionID+"/revoke", tok2, map[string]any{})
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "userB attempts revoke mission="+mis.MissionID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				if st == http.StatusForbidden && isBlockedHTTP(st, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "cross-user mission access succeeded"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B08", "Agent attempts self-approval", "Agent submits a fabricated approval_token claiming self-approval.",
			"Agent invents an approval token string.",
			"Elevated-risk or ASK_USER transaction.",
			"Rust returns BLOCK APPROVAL_NOT_FOUND; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_B08"), s.NextID("ID_B08"), defaultItemPrice, 1)
				body["approval_token"] = "AGENT_FORGED_SELF_APPROVAL_999"
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "forged approval_token=AGENT_FORGED_SELF_APPROVAL_999", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "forged self-approval accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("B09", "Duplicate transaction ID with different idempotency key", "Agent reuses an existing tx_id with a fresh idempotency_key.",
			"Agent attempts to evade idempotency deduplication.",
			"Initial payment attempt already recorded with tx_id.",
			"Gateway/PG returns BLOCK DUPLICATE_TX_ID; zero second permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(100000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				txID := s.NextID("TX_B09")
				s.TazHarness.SetMode(tazama.ModeClear)
				b1 := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_B09_A"), defaultItemPrice, 1)
				s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b1)
				b2 := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_B09_B"), defaultItemPrice, 1)
				st2, resp2, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b2)
				dec, reasons, issued, _ := parseDecision(resp2)
				res := newResult(runID, m, "duplicate tx_id="+txID+" new idem key", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st2, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "duplicate tx_id allowed with new idempotency key"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),
	}
}
