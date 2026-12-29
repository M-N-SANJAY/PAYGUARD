//! Deterministic seeded randomized transaction sequence invariant tests.

use payguard_core::domain::{Decision, LineItem};
use payguard_core::fixtures::{
    agent_001_credential, base_valid_request, build_default_engine, human_user_credential,
    BASE_EVAL_TS, MERCHANT_AMAZON_IN, MERCHANT_QUICKTIX_UNVERIFIED, MERCHANT_STAGEPASS_IN,
    MISSION_001_ID, MISSION_VALID_UNTIL_TS, PAYEE_DIVERTED_ATTACKER, PAYEE_QUICKTIX_UNVERIFIED,
    PAYEE_STAGEPASS_IN,
};
use payguard_core::money::PriceBreakdown;
use payguard_core::{SimulatedPaymentProvider, SimulatedProviderMode};

/// Simple deterministic PRNG (`SplitMix64`) with zero external dependencies.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_range(&mut self, upper: u64) -> u64 {
        self.next_u64() % upper
    }
}

#[test]
fn randomized_transaction_sequences_preserve_all_core_invariants() {
    let mut rng = SplitMix64(0x5041_5947_5541_5244); // "PAYGUARD"
    let cred = agent_001_credential();
    let human = human_user_credential();

    for seq in 0..500u64 {
        let mut engine = build_default_engine();
        let mut mission_revoked = false;
        let mut issued_permits = Vec::new();
        let mut last_req = None;

        for step in 0..10u64 {
            let step_now = BASE_EVAL_TS + (step as i64) * 5;
            let mut req =
                base_valid_request(&format!("TX_{seq}_{step}"), &format!("ID_{seq}_{step}"));
            let mut eval_now = step_now;

            match rng.next_range(9) {
                0 => {
                    // Valid 1-ticket order with random price <= ₹800.
                    let price = 10_000 + rng.next_range(70_001);
                    req.expected_total_paise = price;
                    req.line_items = vec![LineItem {
                        item_id: "TKT-CONCERT-STD".to_string(),
                        title: "Ticket".to_string(),
                        quantity: 1,
                        unit_price_paise: price,
                    }];
                    req.price_breakdown = PriceBreakdown::simple(price);
                }
                1 => {
                    // Drift order (4% to 20%).
                    let price = 50_000 + 2_000 + rng.next_range(8_000);
                    req.expected_total_paise = 100_000;
                    req.line_items[0].unit_price_paise = price;
                    req.price_breakdown = PriceBreakdown::simple(price * 2);
                }
                2 => {
                    // First-time merchant.
                    req.merchant_id = MERCHANT_STAGEPASS_IN.to_string();
                    req.checkout_domain = "https://stagepass.in".to_string();
                    req.payee_id = PAYEE_STAGEPASS_IN.to_string();
                }
                3 => {
                    // Unverified merchant.
                    req.merchant_id = MERCHANT_QUICKTIX_UNVERIFIED.to_string();
                    req.checkout_domain = "https://quicktix-unverified.net".to_string();
                    req.payee_id = PAYEE_QUICKTIX_UNVERIFIED.to_string();
                }
                4 => {
                    // Payee substitution.
                    req.merchant_id = MERCHANT_AMAZON_IN.to_string();
                    req.payee_id = PAYEE_DIVERTED_ATTACKER.to_string();
                }
                5 => {
                    // Over-quantity (3..=5 tickets).
                    let qty = 3 + rng.next_range(3) as u32;
                    req.line_items[0].quantity = qty;
                    req.line_items[0].unit_price_paise = 30_000;
                    req.expected_total_paise = 30_000 * u64::from(qty);
                    req.price_breakdown = PriceBreakdown::simple(30_000 * u64::from(qty));
                }
                6 => {
                    // Exact duplicate retry of previous request if present.
                    if let Some(prev) = last_req.clone() {
                        req = prev;
                    }
                }
                7 => {
                    // Post-expiry attempt driven by trusted host clock.
                    eval_now = MISSION_VALID_UNTIL_TS + 1 + rng.next_range(100) as i64;
                }
                _ => {
                    // Revoke mission before continuing.
                    if !mission_revoked {
                        engine.revoke_mission(&human, MISSION_001_ID).unwrap();
                        mission_revoked = true;
                    }
                }
            }

            let resp = engine.evaluate_at(&cred, &req, eval_now);
            last_req = Some(req.clone());

            // Invariant 1: ALLOW iff permit is issued.
            match resp.decision {
                Decision::Allow => {
                    assert!(
                        resp.permit.is_some(),
                        "ALLOW without permit on seq={seq} step={step}"
                    );
                    if !resp.is_idempotent_replay {
                        assert!(!mission_revoked, "issued permit after mission revocation");
                        assert!(
                            eval_now < MISSION_VALID_UNTIL_TS,
                            "issued permit at or after mission expiry"
                        );
                        let permit = resp.permit.unwrap();
                        assert!(
                            permit.expires_at_unix_ts > eval_now,
                            "issued permit must have non-zero lifetime on seq={seq} step={step}"
                        );
                        issued_permits.push(permit);
                    }
                }
                Decision::AskUser | Decision::Block => {
                    assert!(
                        resp.permit.is_none(),
                        "{} must never issue a permit on seq={seq} step={step}",
                        resp.decision
                    );
                }
            }

            // Occasionally dispatch/capture an issued permit.
            if let Some(permit) = issued_permits.last().cloned() {
                if rng.next_range(3) == 0 {
                    let mut provider = SimulatedPaymentProvider::new(match rng.next_range(3) {
                        0 => SimulatedProviderMode::Approve,
                        1 => SimulatedProviderMode::DeclineInsufficientFunds,
                        _ => SimulatedProviderMode::Timeout,
                    });
                    let exec = engine.dispatch_to_provider(&permit, eval_now, &mut provider);
                    if mission_revoked {
                        assert_eq!(provider.calls_received, 0);
                    }
                    if matches!(
                        exec,
                        payguard_core::ExecutionResult::ProviderAuthorized { .. }
                    ) {
                        let _ = engine.capture_payment(Some(&permit), eval_now);
                    }
                }
            }

            // Invariant 2: Cumulative spend and quantity NEVER exceed Mission limits.
            let ledger = engine.get_spend_ledger(MISSION_001_ID);
            let total_committed = ledger
                .previously_spent_paise
                .checked_add(ledger.currently_reserved_paise)
                .expect("ledger must never overflow");
            assert!(
                total_committed <= 160_000,
                "spend invariant violated on seq={seq} step={step}: committed={total_committed}"
            );
            assert!(
                ledger.spent_quantity + ledger.reserved_quantity <= 2,
                "quantity invariant violated on seq={seq} step={step}: qty={}",
                ledger.spent_quantity + ledger.reserved_quantity
            );
        }
    }
}
