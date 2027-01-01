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

## Additional Checks Implemented in `kynex_ap2`

Inspecting the upstream SDK at commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43` revealed specific gaps/quirks that `kynex_ap2/verification.py` explicitly guards:

1. **Merchant `checkout_jwt` Signature Verification**: `CheckoutMandateChain.extract_parsed_checkout_object` decodes `checkout_jwt` without verifying its signature. `kynex_ap2` calls `verify_jwt(checkout_jwt, merchant_public_jwk)` **before** parsing `Checkout`.
2. **Exact `checkout_jwt` & Hash Equality**: Verifies `closed_checkout.checkout_jwt == presented_checkout_jwt` and `compute_sha256_b64url(checkout_jwt) == closed_checkout.checkout_hash == closed_payment.transaction_id`.
3. **Key Binding (`cnf.jwk`) + `aud` / `nonce`**: Passes explicit `expected_aud`, `expected_nonce`, `clock_skew_seconds=0`, and `current_time=evaluation_unix_ts` on `AUTONOMOUS` chains, and compares both open mandates' `cnf.jwk` fingerprints against Rust's registered agent public key.
4. **Explicit Open Checkout → Open Payment Linkage**: Requires exactly one `payment.reference` constraint in `OpenPaymentMandate` whose `conditional_transaction_id` matches the computed `sd_hash` of segment 0 of the checkout delegation chain.
5. **Unsupported `vct` Pre-Scan**: Detects non-`.1` mandate `vct` versions explicitly and returns `UNSUPPORTED_MANDATE_VERSION`.
6. **Public JWK Guard**: Rejects any trusted JWK containing private scalar `d` or using a curve other than EC P-256.
7. **Deterministic Fixture `iat`**: `kb_sd_jwt.create` reads wall-clock `time.time()`; `kynex_ap2/fixtures.py` patches `ap2.sdk.sdjwt.kb_sd_jwt.time.time` when minting deterministic fixture bundles.
8. **`ReceiptClient.verify_receipt` Type Mismatch**: Upstream annotates `receipt_issuer_public_key` as `ec.EllipticCurvePublicKey` but forwards it to `jwt_helper.verify_jwt` which requires a `jwcrypto.jwk.JWK`; `kynex_ap2` passes a `JWK` and a non-`None` reference lookup callback.

## Flows Supported in Phase 1

- **Human-Present (`DIRECT`)**: Single user-signed `CheckoutMandate` (`mandate.checkout.1`) and `PaymentMandate` (`mandate.payment.1`), linked to a merchant-signed `checkout_jwt` hash, with optional signed receipt.
- **Human-Not-Present (`AUTONOMOUS`)**: Two-hop `~~` chains — user-signed `OpenCheckoutMandate` (`mandate.checkout.open.1`) / `OpenPaymentMandate` (`mandate.payment.open.1`) carrying `cnf.jwk` for the agent key, extended by agent-signed closed mandates (`kb+sd-jwt`), linked via `payment.reference` (`open_checkout_sd_hash`) and `checkout_hash`.

## Synthetic Test Fixtures

All keys in `fixtures/ap2/*.json` are deterministically derived synthetic EC P-256 keys (`SHA-256("KYNEX_SYNTHETIC_TEST_KEY_V1:" + label)`). They are test fixtures for Phase 1 verification, not real payment credentials or officially issued third-party credentials.

## End-to-End Integration Architecture (HP & HNP)

KYNEX acts as the mandatory authorization and execution-control layer between the official Google AP2 sample roles (`C:\dev\AP2`, commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`) and payment execution.

### Human-Present (`DIRECT`) Execution Path

```text
AP2 Shopping Agent (adk web, :8000)
  → AP2 Merchant Agent (:8001)  [creates signed checkout_jwt, forwards checkout_jwt_hash & expected_total_minor]
  → AP2 Credentials Provider (:8002)  [scoped payment credential lookup; raw PAN/cryptogram never logged or forwarded]
  → AP2 Merchant Payment Processor (:8003)  [KYNEX_ENABLED=true; direct _complete_payment bypass raises RuntimeError]
  → python/kynex_ap2/processor_bridge.py  [Ed25519 kynex.agent-sig.v1 signed request; opaque SHA-256 credential ref]
  → Go Gateway POST /v1/payments/ap2/execute  [strict JSON, requireAgent, payments:create check]
  → Rust Worker (Rules 1–10) + python/kynex_ap2/verification.py  [full cryptographic mandate & checkout_jwt verification]
  → PostgreSQL + VPEB (snapshots & append-only events)
  → Decision:
      * ALLOW    → Mock Payment Provider (Authorize + optional Capture) → unsigned PaymentReceipt JSON + honest receipt_signed=false
      * ASK_USER → Paused transaction (zero provider calls) → A2A input_required (kynex_approval challenge + /decisions/{tx_id})
                   → Consumer approves via WebAuthn session → safe same-tx_id resume re-evaluates Rust Rules 1–10
      * BLOCK    → Rejected (zero provider calls) → Error PaymentReceipt + A2A failed
```

### Human-Not-Present (`AUTONOMOUS`) Execution Path

```text
AP2 Merchant MCP (trigger, :8181)  [stores checkout_mandate_chain, checkout_nonce, checkout_jwt]
  → AP2 MPP MCP (:8183, POST /initiate-payment)  [KYNEX_ENABLED=true, flow_mode="AUTONOMOUS"]
  → python/kynex_ap2/processor_bridge.py
  → Go Gateway POST /v1/payments/ap2/execute
  → Rust Worker (Rules 1–10) + AP2 open→closed chain verification (cnf.jwk, aud, nonce, open_checkout_sd_hash)
  → ALLOW → Mock Payment Provider → genuine ES256-signed PaymentReceipt JWT (receipt_signed=true)
          → POST /v1/payments/{tx_id}/ap2/receipt (server-verified 3-part JWS required when receipt_signed=true)
```

### Authenticated AP2 Gateway Endpoints

- **`POST /v1/payments/ap2/execute`**: Strictly agent-authenticated (`requireAgent` + `payments:create` capability). Uses strict JSON decoding (`DisallowUnknownFields`). Requires non-null `ap2_bundle` object containing verbatim signed AP2 artifacts; accepts optional non-secret `ap2_correlation` (`ap2_context_id`, `ap2_task_id`, opaque `payment_credential_ref`, `flow_mode`). Never trusts caller-supplied `verified` flags.
- **`POST /v1/payments/{tx_id}/ap2/receipt`**: Strictly agent-authenticated with agent ownership check. Enforces honest signature semantics: `receipt_signed=true` requires a compact 3-part JWS `receipt_jwt` (`400 INVALID_RECEIPT_SIGNATURE_CLAIM` otherwise). Refuses `Success` receipts on non-authorized/non-succeeded transactions (`409`). Computes SHA-256 server-side and appends `AP2_RECEIPT_RECORDED` to the VPEB event chain.

### Safe Same-`tx_id` `ASK_USER` Resumption & Idempotency

- Legal attempt transition `ASK_USER → HELD` is allowed only inside `resumeAskUserAttemptTx`, which re-verifies agent status, capability grant, active approval for `(mission_id, tx_id, mission_version)`, `consumed_ap2_mandates`, and re-runs full Rust `EvaluateAuthoritative` before issuing a permit.
- Immutable `payment_evidence_snapshots` are never updated; resumption appends `USER_APPROVAL_CONSUMED`, `AUTHORIZATION_RESUMED_ALLOW`, and `PERMIT_ISSUED` (or `RESUME_BLOCKED`) events.
- Resuming a cancelled (`ABORTED`) attempt fails closed with `BLOCK` / `PAYMENT_CANCELLED_BY_USER`.
- Exact idempotent replay of a settled `SUCCEEDED` attempt returns the persisted outcome (`is_idempotent_replay: true`, `provider_executed: false`). Non-terminal `UNKNOWN`/`SENT`/`CAPTURE_SENT` retries and `PrepareDispatchTx` re-dispatch remain strictly blocked with `BLIND_RETRY_PROHIBITED_ON_UNKNOWN_STATE`.

### Port Allocation

| Service | Default Port | Env Var / Notes |
|---|---|---|
| KYNEX PostgreSQL | `127.0.0.1:5433` | Docker `kynex-postgres` (preserved across runs) |
| KYNEX Go Gateway | `127.0.0.1:8080` | `KYNEX_LISTEN_ADDR` |
| KYNEX React Frontend | `localhost:5173` | Must use `localhost` for WebAuthn RP ID |
| AP2 HP Shopping Agent (`adk web`) | `127.0.0.1:8000` | No collision |
| AP2 HP Merchant Agent | `127.0.0.1:8001` | No collision |
| AP2 HP Credentials Provider | `127.0.0.1:8002` | No collision |
| AP2 HP Merchant Payment Processor | `127.0.0.1:8003` | No collision |
| AP2 HNP Shopping Agent v2 | `127.0.0.1:8180` | `AGENT_PORT=8180` (upstream default `8080` collides with KYNEX gateway) |
| AP2 HNP Merchant Trigger | `127.0.0.1:8181` | `MERCHANT_TRIGGER_PORT=8181` |
| AP2 HNP Credentials Provider Trigger | `127.0.0.1:8182` | `CREDENTIALS_PROVIDER_TRIGGER_PORT=8182`, `CREDENTIALS_PROVIDER_PAYMENT_RECEIPT_URL=http://127.0.0.1:8182/payment-receipt` |
| AP2 HNP MPP Trigger | `127.0.0.1:8183` | `MERCHANT_PAYMENT_PROCESSOR_TRIGGER_PORT=8183`, `MERCHANT_PAYMENT_PROCESSOR_INITIATE_PAYMENT_URL=http://127.0.0.1:8183/initiate-payment` |
| AP2 HNP Web Client (optional) | `localhost:5174` | Upstream default `5173` collides with KYNEX frontend; started only if `node_modules` is installed |

### Live Judge Demonstration Runbook (Sample Agent → Real-Time KYNEX Activity)

This section documents the verified end-to-end live flow where a human chats with Google's official AP2 sample shopping agent on `http://127.0.0.1:8000` and watches the real KYNEX authorization, AP2 verification, and `MockProvider` lifecycle update live inside `http://localhost:5173/activity` (via authenticated, owner-scoped SSE `GET /v1/payments/stream` with automatic polling fallback).

#### Required Environment Variables (Names Only — Never Print Values)

- `KYNEX_ADMIN_TOKEN`: Required to launch the Go gateway and idempotently register `AGT_AP2_SHOPPING` and `merchant_1`.
- `GOOGLE_API_KEY` (or `GOOGLE_GENAI_USE_VERTEXAI=true`): Required for live Gemini chat in `adk web` / `shopping_agent`. Loaded silently from `C:\dev\AP2\.env` or process environment.
- Optional overrides (default to local `docker-compose.yml` PostgreSQL on `127.0.0.1:5433/kynex`): `KYNEX_DATABASE_URL`, `KYNEX_MIGRATOR_DATABASE_URL`, `KYNEX_PG_DB`, `KYNEX_PG_PORT`, `KYNEX_MISSION_ID`.

#### Step 1 — Dry Run & Integrated Startup

```powershell
# Validate paths, ports, and env presence without creating files or starting processes
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hp -DryRun

# Start KYNEX (PostgreSQL 5433, Go gateway 8080, React UI 5173)
# + Google AP2 HP sample services (Shopping Agent 8000, Merchant 8001, CP 8002, MPP 8003)
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hp -MissionId MIS_AP2_HP
```

Note: The startup script fails fast if target ports are already occupied (identifying port/PID/name without killing unrelated processes), runs `scripts/db-migrate.ps1 -Action up`, asserts `/healthz` reports `database_status=ok` and `evidence_store_status=ready`, bootstraps/syncs `AGT_AP2_SHOPPING` and `merchant_1`'s EC P-256 public JWK (never private `"d"`), and checks real A2A readiness endpoints.

#### Step 2 — Verify Health Endpoints

```powershell
Invoke-RestMethod http://127.0.0.1:8080/healthz
Invoke-RestMethod http://127.0.0.1:8000/list-apps
Invoke-RestMethod http://127.0.0.1:8001/a2a/merchant_agent/.well-known/agent-card.json
Invoke-RestMethod http://127.0.0.1:8002/a2a/credentials_provider/.well-known/agent-card.json
Invoke-RestMethod http://127.0.0.1:8003/a2a/merchant_payment_processor_agent/.well-known/agent-card.json
```

#### Step 3 — Open KYNEX & Configure Mission

1. Open `http://localhost:5173` (use `localhost`, not `127.0.0.1`, for WebAuthn RP ID).
2. Sign in with your passkey.
3. Open **Missions → Create mission**:
   - Mission reference ID: `MIS_AP2_HP`
   - Registered assistant: `AGT_AP2_SHOPPING`
   - Currency: `USD`
   - Maximum spending amount: `500`, Maximum single-item price: `250`, Price-drift limit: `300` bps (`3%`)
   - Check **Require trusted verified merchants only** and **Require Google AP2 signed order evidence** (uncheck seller-signed quote for AP2 mode)
   - Optional: Check **Require step-up approval on first payment to a new merchant** to demonstrate Case B (`ASK_USER` → approve → resume), or leave unchecked for immediate Case A (`ALLOW`) on the first purchase.
4. Approve and activate the Mission, then open **Connected assistants** and grant `payments:create` to `AGT_AP2_SHOPPING` on `MIS_AP2_HP`.
5. Keep `http://localhost:5173/activity` open side-by-side and confirm the **Live** connection badge is teal (`connected`).

#### Step 4 — Interact With the Live Sample Agent & Trigger Payments

Open `http://127.0.0.1:8000`, select **`shopping_agent`**, and chat naturally:

- **Case A — Legitimate Allowed Purchase (`ALLOW` → `MockProvider` → `SUCCEEDED`)**:
  - Ask e.g. `"I want to buy a pair of running shoes under $150"`.
  - Select an item, pick a shipping address and card payment method, and confirm the checkout summary.
  - Watch `Activity` update live without refreshing: `AP2 HP`, `AP2 Verified`, `Completed`, `CAPTURED` (mock provider only). Click the row to inspect **Recorded lifecycle events** (`PAYMENT_REQUEST_RECEIVED` → `AP2_VERIFICATION_STARTED` → `AP2_VERIFICATION_PASSED` → `AUTHORIZATION_STARTED` → `AUTHORIZATION_EVALUATED` → `PERMIT_ISSUED` → `AP2_CORRELATION_RECORDED` → `SENT_TO_PROVIDER` → `AUTHORIZED_AT_PROVIDER` → `CAPTURE_SENT` → `CAPTURED` → `AP2_RECEIPT_RECORDED`) and SHA-256 artifact hashes.
- **Case B — Step-Up Approval (`ASK_USER` → Approve → Resume Same `tx_id`)**:
  - When a checkout triggers `ASK_USER` (e.g., first payment to `merchant_1` with first-time-merchant approval enabled, or price drift exceeding `3%`), `Activity` immediately shows **Pending decision** with zero provider calls.
  - Open the transaction in KYNEX (`/decisions/{tx_id}`) and click **Approve this payment once** (or **Cancel payment**).
  - Return to the `shopping_agent` chat and reply to resume (e.g. `"I approved it in KYNEX, please resume the payment"`). The exact same transaction updates live in `Activity` to `Completed` (or `Blocked`/`ABORTED` if cancelled).
- **Case C — Policy Violation (`BLOCK`, Zero Provider Calls)**:
  - Ask e.g. `"I want to buy a high-end laptop over $600"` (exceeds the `$250` per-item and `$500` total Mission limit).
  - Confirm checkout. `Activity` immediately shows **Blocked** (`UNIT_PRICE_EXCEEDED` / `TOTAL_BUDGET_EXCEEDED`) with zero provider execution and no override/approve button.

#### Step 5 — Clean Shutdown

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Stop
```

Only processes launched by `start-ap2-integrated.ps1` (verified by PID + UTC start ticks) are stopped; PostgreSQL (`kynex-postgres` on `5433`) and unrelated processes are left untouched.

#### Live Demo Troubleshooting

- **Port already occupied**: `start-ap2-integrated.ps1` prints the conflicting port, PID, and process name. Stop the stale process manually before restarting.
- **Activity shows `Reconnecting` or `Disconnected`**: Confirm you are signed in with a valid bearer session on `http://localhost:5173` and `http://127.0.0.1:8080/healthz` returns `200`. If SSE (`GET /v1/payments/stream`) is interrupted, the UI automatically falls back to polling and reconnects with backoff.
- **Transaction not appearing under `MIS_AP2_HP`**: Verify the Mission currency (`USD`), active status, approved version (`v1`), `payments:create` grant for `AGT_AP2_SHOPPING`, and `merchant_1` JWK registration match the current `.temp-ap2-runtime` keys.

### Startup, Health Check, Dry-Run & Shutdown Commands

```powershell
# Strict dry runs (no directories, files, Docker calls, or process changes; admin token not required)
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hp -DryRun
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hnp -DryRun

# Start KYNEX (5433, 8080, 5173) + AP2 Human-Present roles (8000–8003) without wiping DB data
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hp -MissionId MIS_AP2_HP

# Start KYNEX (5433, 8080, 5173) + AP2 Human-Not-Present services (8180–8183, optional 5174)
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hnp -MissionId MIS_AP2_HNP

# Optional: start only HNP trigger servers (8181–8183) without KYNEX or Shopping Agent v2
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hnp -SkipKynex -SkipShoppingAgent

# Safely stop ONLY processes started by this script (verifies PID + start time; leaves PostgreSQL untouched)
powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Stop

# Health checks
Invoke-RestMethod http://127.0.0.1:8080/healthz
Invoke-RestMethod http://127.0.0.1:8180/a2a/shopping_agent/.well-known/agent-card.json # HNP agent

# Run cross-repo integration tests (isolated testpg clusters; live port 5433 untouched)
cd gateway
go test -v -timeout 180s -run TestAP2ExecuteEndpointLifecycleApprovalCancelReceiptAndRestart ./internal/server
go test -v -timeout 360s -run TestAP2HumanPresentCrossRepoE2E ./internal/server
go test -v -timeout 360s -run TestAP2HumanNotPresentCrossRepoE2E ./internal/server
```

**Prerequisites & Troubleshooting**:
- Requires Docker (`kynex-postgres` on `127.0.0.1:5433`), Go, Rust (`target/debug/kynex.exe`), Node/npm (`web/`), Python `uv`, and `C:\dev\AP2\.venv`.
- Real launches require `KYNEX_ADMIN_TOKEN` (set in environment, `.env`, or `-AdminToken`).
- Live LLM agent chat (`adk web` / `shopping_agent_v2`) requires `GOOGLE_API_KEY` (or `GOOGLE_GENAI_USE_VERTEXAI=true`). Use `-SkipShoppingAgent` when exercising trigger servers directly without a key.
- Startup tracks owned PIDs and UTC start ticks in `.temp-ap2-runtime/processes.json`, rolls back automatically if any launched service crashes or times out, and prints the failing service's stderr tail from `.temp-ap2-runtime/logs/`.
- If a prior run crashed leaving stale entries, `-Stop` safely skips already-exited PIDs and refuses to kill any PID whose start time does not match.

### Upstream AP2 SDK Known Issue (`e1ea56db72a6385bce3e5c1112b3a56ce60acb43`)

Two unit tests fail on an **unmodified clean checkout** of upstream AP2 commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`:

- `code/sdk/python/ap2/tests/kb_sd_jwt_intermediate_tests.py::test_verify_rejects_aud_mismatch`
- `code/sdk/python/ap2/tests/kb_sd_jwt_intermediate_tests.py::test_verify_rejects_nonce_mismatch`

**Root Cause**: In upstream `code/sdk/python/ap2/sdk/sdjwt/kb_sd_jwt.py` (lines 124–131), `kb_sd_jwt.verify()` calls `common.verify_expected_claims(..., expected_aud=..., expected_nonce=...)` only when `typ in TYP_TERMINAL` (`kb+sd-jwt`), skipping `aud`/`nonce` validation on intermediate delegation hops (`typ="kb+sd-jwt+kb"`).

**Reproduction**:
```powershell
git -C C:\dev\AP2 archive --format=zip -o $env:TEMP\ap2-sdk.zip e1ea56db72a6385bce3e5c1112b3a56ce60acb43 code/sdk
Expand-Archive $env:TEMP\ap2-sdk.zip -DestinationPath $env:TEMP\ap2-sdk-clean -Force
$env:PYTHONPATH = "$env:TEMP\ap2-sdk-clean\code\sdk\python"
C:\dev\AP2\.venv\Scripts\python.exe -m pytest "$env:TEMP\ap2-sdk-clean\code\sdk\python\ap2\tests\kb_sd_jwt_intermediate_tests.py" -v
```

**KYNEX Impact & Mitigation**:
- We do **not** patch the upstream SDK checkout.
- KYNEX's supported autonomous flow uses **2-hop chains** (root `sd-jwt` open mandate → terminal `kb+sd-jwt` closed mandate), where `TYP_TERMINAL` enforcement **does** execute.
- Audience and nonce mismatches are independently tested at both the unit boundary (`python/tests/test_ap2_verification.py::test_wrong_audience_or_nonce_rejected`) and the cross-repo HNP gateway boundary (`TestAP2HumanNotPresentCrossRepoE2E/02_AudienceMismatch_Blocked` and `/03_NonceMismatch_Blocked`).
- **Required before supporting 3+ hop chains**: Add explicit `aud` and `nonce` verification for every intermediate `kb+sd-jwt+kb` hop inside `kynex_ap2/verification.py`.

### Known Limitations

- **Mock Payment Provider (NOT Real Settlement)**: All authorizations/captures run against KYNEX's simulated `MockProvider` (no real bank, UPI, or card settlement). `CAPTURED` reflects mock capture only. This system is not production-ready.
- **Receipt Signatures**: HP mode emits unsigned AP2 `PaymentReceipt` JSON (`receipt_signed: false`) unless `MERCHANT_PAYMENT_PROCESSOR_SIGNING_KEY_PATH` is configured; HNP mode signs ES256 `PaymentReceipt` JWTs (`receipt_signed: true`) using the MPP key.
- **VPEB Bundle Signing**: Default mode is `HASH_ONLY` unless `KYNEX_EVIDENCE_SIGNING_KEY` is configured.
- **Live LLM Chat**: Requires the user's own `GOOGLE_API_KEY` (or `GOOGLE_GENAI_USE_VERTEXAI=true`) in environment or `C:\dev\AP2\.env`.
- **Open Mandate Recurrence / Budget Tracking**: `AgentRecurrence` and `Budget` constraints require durable `mandate_usage_context` and safely fail closed when omitted.
- **Alternate Rail (`x402`)**: Upstream `merchant_agent_mcp/server.py` contains a separate `x402` settlement path (`localhost:8084/settle-payment`) outside the card flow scope of this integration.
