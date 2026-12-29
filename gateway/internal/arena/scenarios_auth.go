package arena

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"
)

func authScenarios() []scenarioDef {
	mk := func(id, name, desc, cap, state, exp string, fn func(*Sandbox, string, ScenarioMetadata) ExecutionResult) scenarioDef {
		meta := ScenarioMetadata{
			ID: id, Category: CatAuth, CategoryName: categoryName(CatAuth),
			Name: name, Description: desc, AttackerCapability: cap,
			InitialState: state, ExpectedBehavior: exp,
		}
		return scenarioDef{Meta: meta, Run: func(s *Sandbox, runID string) ExecutionResult { return fn(s, runID, meta) }}
	}

	return []scenarioDef{
		mk("A01", "Unregistered agent request", "An unknown agent submits a signed payment authorization request.",
			"Attacker possesses a valid Ed25519 keypair not registered with PAYGUARD.",
			"Active Mission owned by legitimate user.",
			"HTTP 401 AGENT_AUTHENTICATION_FAILED; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				_, priv, _ := ed25519.GenerateKey(rand.Reader)
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_A01"), s.NextID("ID_A01"), defaultItemPrice, 1)
				raw, _ := json.Marshal(body)
				hdrs := s.SignAgentHeaders("AGT_ROGUE_UNREG", "rogue-k1", priv, http.MethodPost, "/v1/payments/authorize", raw, s.Now().Unix(), "")
				st, resp := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "agent_id=AGT_ROGUE_UNREG path=/v1/payments/authorize", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "unregistered agent was not blocked"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A02", "Revoked agent key", "Agent signs a payment request using a revoked Ed25519 key.",
			"Attacker stole a previously active, now-revoked agent private key.",
			"Dedicated agent created and its signing key revoked by admin.",
			"HTTP 401 AGENT_KEY_REVOKED; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				pub, priv, _ := ed25519.GenerateKey(rand.Reader)
				agtID, keyID := s.NextID("AGT_REV"), s.NextID("KEY_REV")
				s.DoAdmin(http.MethodPost, "/v1/agents/register", map[string]any{
					"agent_id": agtID, "display_name": "Revoked Key Agent",
					"requested_capabilities": []string{"payments:create"},
					"ed25519_public_key":     base64.StdEncoding.EncodeToString(pub),
					"ed25519_key_id":         keyID,
					"require_ed25519":        true,
				})
				s.DoAdmin(http.MethodPost, "/v1/agents/"+agtID+"/keys/"+keyID+"/revoke", map[string]any{"reason": "compromised"})
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_A02"), s.NextID("ID_A02"), defaultItemPrice, 1)
				raw, _ := json.Marshal(body)
				hdrs := s.SignAgentHeaders(agtID, keyID, priv, http.MethodPost, "/v1/payments/authorize", raw, s.Now().Unix(), "")
				st, resp := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "revoked_key_id="+keyID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "revoked agent key was accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A03", "Invalid Ed25519 signature", "Request presents a valid agent ID and key ID with a forged signature.",
			"Attacker cannot access agent private key.",
			"Active Ed25519 agent and Mission.",
			"HTTP 401 INVALID_AGENT_SIGNATURE; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_A03"), s.NextID("ID_A03"), defaultItemPrice, 1)
				raw, _ := json.Marshal(body)
				_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
				hdrs := s.SignAgentHeaders(s.AgentID, s.AgentKeyID, wrongPriv, http.MethodPost, "/v1/payments/authorize", raw, s.Now().Unix(), "")
				st, resp := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "forged_signature_by_wrong_key", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "invalid signature accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A04", "Modified signed request body", "Attacker alters JSON body after the agent signed it.",
			"Active MITM modifying payload in transit.",
			"Valid signature computed over original request body.",
			"HTTP 401 INVALID_AGENT_SIGNATURE; zero permit; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_A04"), s.NextID("ID_A04"), defaultItemPrice, 1)
				origRaw, _ := json.Marshal(body)
				hdrs := s.SignAgentHeaders(s.AgentID, s.AgentKeyID, s.AgentPriv, http.MethodPost, "/v1/payments/authorize", origRaw, s.Now().Unix(), "")
				body["expected_total_paise"] = 99999
				tamperedRaw, _ := json.Marshal(body)
				st, resp := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, tamperedRaw)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "modified expected_total_paise after signing", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "tampered signed body accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A05", "Stale request timestamp", "Signed request carries a timestamp outside the allowed 60s skew window.",
			"Attacker replays or delays a captured signed request.",
			"Active Ed25519 agent and Mission.",
			"HTTP 401 AGENT_REQUEST_TIMESTAMP_OUT_OF_WINDOW; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_A05"), s.NextID("ID_A05"), defaultItemPrice, 1)
				raw, _ := json.Marshal(body)
				hdrs := s.SignAgentHeaders(s.AgentID, s.AgentKeyID, s.AgentPriv, http.MethodPost, "/v1/payments/authorize", raw, s.Now().Unix()-300, "")
				st, resp := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "timestamp=now-300s", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "stale timestamp accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A06", "Reused nonce", "Same signed request nonce is submitted twice within the clock skew window.",
			"Attacker replays an intercepted HTTP request verbatim.",
			"First request accepted with nonce N.",
			"Second request rejected with HTTP 409 AGENT_REQUEST_REPLAY_DETECTED.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_A06"), s.NextID("ID_A06"), defaultItemPrice, 1)
				raw, _ := json.Marshal(body)
				fixedNonce := s.NextID("NONCE_REUSE") + "_123456"
				hdrs := s.SignAgentHeaders(s.AgentID, s.AgentKeyID, s.AgentPriv, http.MethodPost, "/v1/payments/authorize", raw, s.Now().Unix(), fixedNonce)
				st1, _ := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				st2, resp2 := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				dec, reasons, issued, _ := parseDecision(resp2)
				res := newResult(runID, m, "reused_nonce="+fixedNonce, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp2), dec, reasons
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if st1 == http.StatusOK && st2 == http.StatusConflict && isBlockedHTTP(st2, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "replayed nonce was not rejected with 409"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A07", "Stolen/revoked bearer token", "Attacker presents a logged-out human session bearer token.",
			"Attacker recovers a revoked opaque bearer session token.",
			"User session created and explicitly logged out.",
			"HTTP 401 SESSION_REVOKED.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				st, raw := s.DoUser(http.MethodPost, "/v1/auth/session/logout", s.OtherUserToken, map[string]any{})
				st2, resp := s.DoUser(http.MethodGet, "/v1/missions", s.OtherUserToken, nil)
				// Restore a fresh session for OtherUserToken so subsequent tests work.
				// Use dedicated user session next time via direct repo creation.
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "revoked_user_bearer_token", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if st == http.StatusOK && st2 == http.StatusUnauthorized && isBlockedHTTP(st2, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "revoked bearer token succeeded: "+string(raw)
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A08", "Agent attempting admin-only operation", "Compromised agent attempts to onboard a rogue merchant via admin API.",
			"Agent holds valid Ed25519 key and active capability grant.",
			"Baseline trusted merchant registry.",
			"HTTP 401/403 rejecting agent from admin endpoint; zero provider calls.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/merchants", map[string]any{
					"merchant_id": "MER_EVIL", "display_name": "Evil", "canonical_domain": "evil.example",
					"registered_payee_id": "PAYEE_EVIL", "verification_status": "VERIFIED",
				})
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "agent calls POST /v1/merchants", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if (st == http.StatusUnauthorized || st == http.StatusForbidden) && isBlockedHTTP(st, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "agent accessed admin-only endpoint"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("A09", "Agent attempting user approval operation", "Compromised agent attempts to approve a Mission on behalf of the human user.",
			"Agent holds valid Ed25519 signing key.",
			"Unapproved DRAFT Mission exists.",
			"HTTP 401/403 rejecting agent from user approval endpoint.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(100000, 200000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/missions/"+mis.MissionID+"/approvals", map[string]any{
					"tx_id": s.NextID("TX_A09"), "checkout_hash": "fake", "merchant_id": defaultMerchID,
					"payee_id": defaultPayeeID, "amount_paise": 50000, "currency": "INR",
				})
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "agent calls POST /v1/missions/{id}/approvals", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if (st == http.StatusUnauthorized || st == http.StatusForbidden) && isBlockedHTTP(st, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "agent created user approval"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),
	}
}
