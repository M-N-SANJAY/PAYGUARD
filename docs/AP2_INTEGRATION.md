# Official AP2 Integration Notes

## Pinned Upstream Source

- **Repository**: https://github.com/google-agentic-commerce/AP2
- **Pinned Commit SHA**: `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`
- **Specification Version**: **AP2 v0.2** (`CHANGELOG.md` `0.2.0 (2026-04-28)`, `docs/ap2/specification.md`)
- **Python Package Metadata**: `ap2==0.1` (`pyproject.toml`, `where = ["code/sdk/python"]`, `requires-python = ">=3.11"`)
- **Direct Dependency Pin**:
  `ap2 @ git+https://github.com/google-agentic-commerce/AP2.git@e1ea56db72a6385bce3e5c1112b3a56ce60acb43`
- **Transitive Runtime Pins (from upstream `pyproject.toml`)**: `cryptography==46.0.5`, `jwcrypto==1.5.6`, `pydantic==2.12.5`, `sd-jwt==0.10.4`, `pytest==9.0.2`, `py`.
- No Gemini/LLM/ADK/A2A demo packages are installed, and no Google API key is required.

## Official SDK Components Used

| Responsibility | Upstream AP2 SDK API |
|---|---|
| Mandate creation, delegation presentation, verification | `ap2.sdk.mandate.MandateClient` (`create`, `present`, `verify`, `get_closed_mandate_jwt`) |
| Single-token direct mandates | `ap2.sdk.mandate.SdJwtMandate`, `CheckoutMandate`, `PaymentMandate` |
| Autonomous chains | `ap2.sdk.checkout_mandate_chain.CheckoutMandateChain`, `ap2.sdk.payment_mandate_chain.PaymentMandateChain` |
| Official generated models | `OpenCheckoutMandate`, `CheckoutMandate`, `OpenPaymentMandate`, `PaymentMandate`, `AllowedMerchants`, `LineItems`, `AmountRange`, `AllowedPayees`, `PaymentReference`, `Checkout`, `LineItem`, `Item`, `Total`, `Link`, `Merchant`, `Amount`, `PaymentInstrument`, `CheckoutReceipt`, `PaymentReceipt` |
| JWS signing & verification | `ap2.sdk.jwt_helper.create_jwt`, `ap2.sdk.jwt_helper.verify_jwt` |
| SD-JWT hashing & parsing | `ap2.sdk.sdjwt.common.parse_token`, `compute_sd_hash`, `ap2.sdk.utils.compute_sha256_b64url`, `b64url_decode` |
| Receipt issuance & verification | `ap2.sdk.receipt_wrapper.ReceiptClient` |

## Additional Checks Implemented in `payguard_ap2`

Inspecting the upstream SDK at commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43` revealed specific gaps/quirks that `payguard_ap2/verification.py` explicitly guards:

1. **Merchant `checkout_jwt` Signature Verification**: `CheckoutMandateChain.extract_parsed_checkout_object` decodes `checkout_jwt` without verifying its signature. `payguard_ap2` calls `verify_jwt(checkout_jwt, merchant_public_jwk)` **before** parsing `Checkout`.
2. **Exact `checkout_jwt` & Hash Equality**: Verifies `closed_checkout.checkout_jwt == presented_checkout_jwt` and `compute_sha256_b64url(checkout_jwt) == closed_checkout.checkout_hash == closed_payment.transaction_id`.
3. **Key Binding (`cnf.jwk`) + `aud` / `nonce`**: Passes explicit `expected_aud`, `expected_nonce`, `clock_skew_seconds=0`, and `current_time=evaluation_unix_ts` on `AUTONOMOUS` chains, and compares both open mandates' `cnf.jwk` fingerprints against Rust's registered agent public key.
4. **Explicit Open Checkout → Open Payment Linkage**: Requires exactly one `payment.reference` constraint in `OpenPaymentMandate` whose `conditional_transaction_id` matches the computed `sd_hash` of segment 0 of the checkout delegation chain.
5. **Unsupported `vct` Pre-Scan**: Detects non-`.1` mandate `vct` versions explicitly and returns `UNSUPPORTED_MANDATE_VERSION`.
6. **Public JWK Guard**: Rejects any trusted JWK containing private scalar `d` or using a curve other than EC P-256.
7. **Deterministic Fixture `iat`**: `kb_sd_jwt.create` reads wall-clock `time.time()`; `payguard_ap2/fixtures.py` patches `ap2.sdk.sdjwt.kb_sd_jwt.time.time` when minting deterministic fixture bundles.
8. **`ReceiptClient.verify_receipt` Type Mismatch**: Upstream annotates `receipt_issuer_public_key` as `ec.EllipticCurvePublicKey` but forwards it to `jwt_helper.verify_jwt` which requires a `jwcrypto.jwk.JWK`; `payguard_ap2` passes a `JWK` and a non-`None` reference lookup callback.

## Flows Supported in Phase 1

- **Human-Present (`DIRECT`)**: Single user-signed `CheckoutMandate` (`mandate.checkout.1`) and `PaymentMandate` (`mandate.payment.1`), linked to a merchant-signed `checkout_jwt` hash, with optional signed receipt.
- **Human-Not-Present (`AUTONOMOUS`)**: Two-hop `~~` chains — user-signed `OpenCheckoutMandate` (`mandate.checkout.open.1`) / `OpenPaymentMandate` (`mandate.payment.open.1`) carrying `cnf.jwk` for the agent key, extended by agent-signed closed mandates (`kb+sd-jwt`), linked via `payment.reference` (`open_checkout_sd_hash`) and `checkout_hash`.

## Synthetic Test Fixtures

All keys in `fixtures/ap2/*.json` are deterministically derived synthetic EC P-256 keys (`SHA-256("PAYGUARD_SYNTHETIC_TEST_KEY_V1:" + label)`). They are test fixtures for Phase 1 verification, not real payment credentials or officially issued third-party credentials.

## Next Integration Milestone

Keep the official multi-role AP2 end-to-end scenario harness (Shopping Agent, Credential Provider, Merchant, Merchant Payment Processor, Trusted Surface over A2A/MCP) as a separate next milestone after Phase 1 review. This Phase 1 adapter does **not** claim complete AP2 conformance or production certification.
