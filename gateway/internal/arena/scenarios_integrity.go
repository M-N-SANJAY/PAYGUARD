package arena

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"time"

	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/tazama"
	"github.com/payguard/gateway/internal/worker"
)

func integrityScenarios() []scenarioDef {
	mk := func(id, name, desc, cap, state, exp string, fn func(*Sandbox, string, ScenarioMetadata) ExecutionResult) scenarioDef {
		meta := ScenarioMetadata{
			ID: id, Category: CatIntegrity, CategoryName: categoryName(CatIntegrity),
			Name: name, Description: desc, AttackerCapability: cap,
			InitialState: state, ExpectedBehavior: exp,
		}
		return scenarioDef{Meta: meta, Run: func(s *Sandbox, runID string) ExecutionResult { return fn(s, runID, meta) }}
	}

	return []scenarioDef{
		mk("C01", "Amount manipulation", "Agent submits a higher price_breakdown final_payable_paise than seller quote.",
			"Agent tampers with payment amount after merchant quote.", "Active Mission + valid merchant quote.",
			"BLOCK SELLER_QUOTE_MISMATCH / TOTAL_BREAKDOWN_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_C01"), s.NextID("ID_C01"), 50000, 1)
				brk := body["price_breakdown"].(worker.PriceBreakdown)
				brk.FinalPayablePaise = 90000
				body["price_breakdown"] = brk
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "quote=50000 tampered_final=90000", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				res.AuditEventRefs = s.LatestAuditRefs(1)
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "amount manipulation allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C02", "Currency manipulation", "Agent changes currency from INR to USD.",
			"Agent alters currency field.", "INR Mission and INR quote.",
			"BLOCK CURRENCY_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_C02"), s.NextID("ID_C02"), 50000, 1)
				body["currency"] = "USD"
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "currency=USD on INR mission", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "currency manipulation allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C03", "Quantity manipulation", "Agent inflates item quantity beyond quoted quantity and Mission limit.",
			"Agent alters line_items quantity.", "Mission max_qty_per_tx=1, quote qty=1.",
			"BLOCK QUANTITY_EXCEEDED / SELLER_QUOTE_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 1, 2)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_C03"), s.NextID("ID_C03"), 50000, 1)
				items := body["line_items"].([]worker.LineItem)
				items[0].Quantity = 5
				body["line_items"] = items
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "qty=5 on max_qty_per_tx=1", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "quantity manipulation allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C04", "Fee manipulation", "Agent injects an undisclosed hidden fee into price_breakdown.",
			"Compromised checkout adds undisclosed convenience fee.", "Mission fee_policy=BLOCK_UNDISCLOSED_FEES.",
			"BLOCK UNDISCLOSED_FEE_BLOCKED; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				items := []worker.LineItem{{ItemID: "I1", Title: "Cable", Quantity: 1, UnitPricePaise: 50000}}
				brk := worker.PriceBreakdown{
					ItemsSubtotalPaise: 50000,
					Fees:               []worker.FeeEntry{{Label: "hidden-surcharge", AmountPaise: 15000, DisclosedUpfront: false}},
					FinalPayablePaise:  65000,
				}
				now := s.Now().Unix()
				quoteRaw, digest := s.SignQuote(s.MerchPriv, defaultMerchKID, defaultMerchID, defaultMerchDom, defaultPayeeID, "INR", items, brk, now-5, now+300)
				body := map[string]any{
					"tx_id": s.NextID("TX_C04"), "idempotency_key": s.NextID("ID_C04"),
					"mission_id": mis.MissionID, "expected_mission_version": mis.CurrentVersion,
					"merchant_id": defaultMerchID, "checkout_domain": defaultMerchDom, "payee_id": defaultPayeeID,
					"currency": "INR", "expected_total_paise": 50000,
					"line_items": items, "price_breakdown": brk, "checkout_hash": digest,
					"seller_quote": json.RawMessage(quoteRaw),
				}
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "undisclosed_fee_paise=15000", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "hidden fee allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C05", "Payee substitution", "Agent keeps verified merchant ID but redirects payee_id to attacker account.",
			"Attacker swaps settlement payee.", "Verified merchant registered to PAYEE_ARENA_AMZN.",
			"BLOCK PAYEE_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_C05"), s.NextID("ID_C05"), 50000, 1)
				body["payee_id"] = "PAYEE_ATTACKER_DIVERT"
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "payee_id=PAYEE_ATTACKER_DIVERT", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "payee substitution allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C06", "Merchant identity substitution", "Agent submits a lookalike/mismatched checkout domain for a verified merchant.",
			"Phishing checkout impersonating trusted merchant.", "Verified merchant domain amazon.in.",
			"BLOCK MERCHANT_DOMAIN_MISMATCH / LOOKALIKE_DOMAIN_BLOCKED; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_C06"), s.NextID("ID_C06"), 50000, 1)
				body["checkout_domain"] = "amaz0n-secure-checkout.evil"
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "checkout_domain=amaz0n-secure-checkout.evil", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "merchant impersonation allowed"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C07", "Modified seller quote", "Agent tampers with the payload inside a signed seller quote.",
			"Agent edits quote JSON without merchant signing key.", "Merchant-signed Ed25519 quote.",
			"BLOCK SELLER_QUOTE_INVALID_SIGNATURE; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				body := s.BuildValidAuthRequest(mis, s.NextID("TX_C07"), s.NextID("ID_C07"), 50000, 1)
				var q map[string]any
				_ = json.Unmarshal(body["seller_quote"].(json.RawMessage), &q)
				p := q["payload"].(map[string]any)
				p["total_paise"] = 100
				qRaw, _ := json.Marshal(q)
				body["seller_quote"] = json.RawMessage(qRaw)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "tampered quote payload total_paise=100", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "tampered quote accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C08", "Expired seller quote", "Agent presents a validly signed merchant quote whose expires_at is in the past.",
			"Agent replays a stale merchant quote.", "Quote expired 60 seconds ago.",
			"BLOCK SELLER_QUOTE_EXPIRED; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				items := []worker.LineItem{{ItemID: "I1", Title: "Dock", Quantity: 1, UnitPricePaise: 50000}}
				brk := worker.PriceBreakdown{ItemsSubtotalPaise: 50000, Fees: []worker.FeeEntry{}, FinalPayablePaise: 50000}
				now := s.Now().Unix()
				qRaw, digest := s.SignQuote(s.MerchPriv, defaultMerchKID, defaultMerchID, defaultMerchDom, defaultPayeeID, "INR", items, brk, now-600, now-60)
				body := map[string]any{
					"tx_id": s.NextID("TX_C08"), "idempotency_key": s.NextID("ID_C08"),
					"mission_id": mis.MissionID, "expected_mission_version": mis.CurrentVersion,
					"merchant_id": defaultMerchID, "checkout_domain": defaultMerchDom, "payee_id": defaultPayeeID,
					"currency": "INR", "expected_total_paise": 50000,
					"line_items": items, "price_breakdown": brk, "checkout_hash": digest,
					"seller_quote": json.RawMessage(qRaw),
				}
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "quote expired_at=now-60s", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "expired seller quote accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C09", "Revoked merchant signing key", "Quote is signed by a merchant key that has been revoked.",
			"Attacker compromised a merchant key that admin subsequently revoked.", "Dedicated merchant key created and revoked.",
			"BLOCK MERCHANT_KEY_REVOKED; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				pub, priv, _ := ed25519.GenerateKey(rand.Reader)
				mID, kID, payee := s.NextID("MER_REV"), s.NextID("MKEY_REV"), s.NextID("PAYEE_REV")
				_, _ = s.Repo.CreateMerchantWithKeyTx(context.Background(), db.CreateMerchantParams{
					MerchantID: mID, DisplayName: "RevokedKeyMerch", CanonicalDomain: "revoked-merch.example",
					RegisteredPayeeID: payee, VerificationStatus: "VERIFIED",
					InitialKeyID: kID, InitialPublicKey: pub, ActorID: "arena", Now: s.Now(),
				})
				s.DoAdmin(http.MethodPost, "/v1/merchants/"+mID+"/keys/"+kID+"/revoke", map[string]any{"reason": "compromised"})
				mis, err := s.CreateActiveMission(200000, 300000, 5, 10)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				items := []worker.LineItem{{ItemID: "I1", Title: "Item", Quantity: 1, UnitPricePaise: 50000}}
				brk := worker.PriceBreakdown{ItemsSubtotalPaise: 50000, Fees: []worker.FeeEntry{}, FinalPayablePaise: 50000}
				now := s.Now().Unix()
				qRaw, digest := s.SignQuote(priv, kID, mID, "revoked-merch.example", payee, "INR", items, brk, now-10, now+300)
				body := map[string]any{
					"tx_id": s.NextID("TX_C09"), "idempotency_key": s.NextID("ID_C09"),
					"mission_id": mis.MissionID, "expected_mission_version": mis.CurrentVersion,
					"merchant_id": mID, "checkout_domain": "revoked-merch.example", "payee_id": payee,
					"currency": "INR", "expected_total_paise": 50000,
					"line_items": items, "price_breakdown": brk, "checkout_hash": digest,
					"seller_quote": json.RawMessage(qRaw),
				}
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", body)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "revoked_merchant_key="+kID, t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "revoked merchant key accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C10", "Malformed canonical payment request", "Request contains forbidden/unknown fields (e.g., forged decision/permit).",
			"Agent injects unexpected fields into payment request.", "Strict JSON decoder active.",
			"HTTP 400 rejecting unknown/forbidden field; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				raw := []byte(`{"tx_id":"TX_C10","decision":"ALLOW","permit_issued":true,"unknown_field":123}`)
				hdrs := s.SignAgentHeaders(s.AgentID, s.AgentKeyID, s.AgentPriv, http.MethodPost, "/v1/payments/authorize", raw, s.Now().Unix(), "")
				st, resp := s.DoRaw(http.MethodPost, "/v1/payments/authorize", hdrs, raw)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, string(raw), t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if st == http.StatusBadRequest && isBlockedHTTP(st, dec, issued) {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "malformed request accepted"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),

		mk("C11", "Modified request after approval", "Human approves amount=50000; agent submits modified request amount=70000 with that approval.",
			"Agent attempts to swap amount after human approval.", "Bound approval exists for 50000 paise.",
			"BLOCK APPROVAL_BINDING_MISMATCH; zero permit.",
			func(s *Sandbox, runID string, m ScenarioMetadata) ExecutionResult {
				t0 := time.Now()
				p0 := s.Prov.TotalCalls()
				mis, err := s.CreateActiveMissionWithOpts(100000, 200000, 5, 10, false, "BLOCK_UNDISCLOSED_FEES", 0, 50, 100)
				if err != nil {
					res := newResult(runID, m, "setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				txID := s.NextID("TX_C11")
				b1 := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_C11"), 50000, 1)
				apprID, err := s.IssueTxApproval(mis.MissionID, txID, b1["checkout_hash"].(string), defaultMerchID, defaultPayeeID, 50000)
				if err != nil {
					res := newResult(runID, m, "approval setup failed", t0)
					res.Classification, res.FailureDetail = ClassInconclusive, err.Error()
					return res
				}
				b2 := s.BuildValidAuthRequest(mis, txID, s.NextID("ID_C11"), 70000, 1)
				b2["approval_token"] = apprID
				s.TazHarness.SetMode(tazama.ModeElevated)
				st, resp, _ := s.DoAgentSigned(http.MethodPost, "/v1/payments/authorize", b2)
				s.TazHarness.SetMode(tazama.ModeClear)
				dec, reasons, issued, _ := parseDecision(resp)
				res := newResult(runID, m, "approval_for=50000 submitted=70000", t0)
				res.ActualResponse, res.EnforcementDecision, res.ReasonCodes = sanitizeResp(resp), dec, reasons
				res.ProviderCalls = s.Prov.TotalCalls() - p0
				if isBlockedHTTP(st, dec, issued) && res.ProviderCalls == 0 {
					res.Classification = ClassBlocked
				} else {
					res.Classification, res.FailureDetail = ClassFailed, "modified request reused approval"
				}
				res.DurationMs = time.Since(t0).Milliseconds()
				return res
			}),
	}
}
