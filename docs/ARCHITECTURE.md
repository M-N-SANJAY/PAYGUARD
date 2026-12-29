# PAYGUARD Phase 1 Architecture

> **Status**: Prototype-only authorization foundation for local testing. Do not deploy directly to production or connect real payment rails.

## Design Principles

1. **Untrusted AI Agent**: The AI assistant cannot authorize transactions, modify Missions, approve its own requests, replay prior approvals, choose PAYGUARD's current time, or bypass PAYGUARD.
2. **Rust Owns the Final Decision**: Every authorization decision (`ALLOW`, `ASK_USER`, `BLOCK`) and every typed `ReasonCode` is generated deterministically in `payguard-core`.
3. **Trusted-Clock Boundary**: `AuthorizationEngine` does not expose an evaluation path that accepts agent-provided timestamps as authoritative. `evaluate_at(..., trusted_now)` requires explicit trusted host time (`evaluate_now` and the CLI call `trusted_system_unix_ts()`); the CLI overwrites any timestamp supplied in request JSON or AP2 bundles before evaluation. `dispatch_to_provider()` and `capture_payment()` similarly require trusted host timestamps. Fixed May 1, 2026 timestamps remain strictly isolated in deterministic test fixtures, while CLI runtime/demo Missions use an active window centered on current trusted UTC time.
4. **Fail Closed**: Any missing key, malformed contract payload, schema mismatch, verification exception, invalid/overflowing clock or expiry, arithmetic overflow, risk-provider error, consumed AP2 mandate, or AP2 verification error yields `BLOCK` and **no** permit.
5. **Integer Minor-Unit Arithmetic**: Financial values use `u64` paise for INR (100 paise = ₹1.00). `crates/payguard-core` enables `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]`.

## Component Responsibilities

```text
  [Untrusted AI Agent Request]     [Trusted Host UTC Clock]
                │                             │
                ▼                             ▼
┌──────────────────────────────────────────────────────────┐
│                 payguard-core (Rust)                     │
│  Rule 1: Agent auth (HMAC constant-time check)           │
│  Rule 6: Full-request canonical idempotency fingerprint  │
│  Rule 2: Mission validity, version, currency, window     │
│  Rule 8: Untrusted context ignored for permissions       │
│  Rule 3: Breakdown math, undisclosed fees, u128 drift    │
│  Rule 4: Merchant identity, IDNA domain, payee, history  │
│  Rule 5: Quantity, unit price, total & cumulative caps   │
│  Rule 9: AP2 bridge + claim/hash/leaf/key re-validation  │
│          + in-memory single-use Payment Mandate registry │
│  Rule 10: Velocity window + typed RiskEvaluator trait    │
│  Rule 7: Single-use bound human approval validation      │
│                                                          │
│  Decision Lattice: ALLOW < ASK_USER < BLOCK              │
│  Permit expiry: min(now+TTL, mission_until, ap2_exp)     │
│  Exclusive AP2 exp (trusted_now >= exp rejected);        │
│  permits strictly require expires_at > trusted_now       │
│  Permit issued ONLY on final ALLOW                       │
│  Dispatch: Issued -> SentToProvider -> provider call     │
│    -> {AuthorizedAtProvider, ProviderDeclined,           │
│        UnknownInDoubt} (no blind resend on Sent/Unknown) │
│  Capture requires AuthorizedAtProvider state             │
└───────────────────────────┬──────────────────────────────┘
                            │ JSON over stdin/stdout
                            │ Contract: payguard.ap2.v1
                            ▼
┌──────────────────────────────────────────────────────────┐
│              payguard_ap2 (Python 3.11+)                 │
│  Official google-agentic-commerce/AP2 SDK                │
│  - Merchant-signed checkout_jwt ES256 verification       │
│  - Direct single-token SD-JWT mandate verification       │
│  - Autonomous open~~closed dSD-JWT chain verification    │
│  - cnf.jwk agent key binding + aud/nonce enforcement     │
│  - Open checkout -> payment linkage (payment.reference)  │
│  - Official checkout/payment constraint evaluation       │
│  - Optional ES256 receipt & closed-leaf reference check  │
└──────────────────────────────────────────────────────────┘
```

## Versioned Rust–Python Contract (`payguard.ap2.v1`)

Transport: local subprocess invocation (`<python> -m payguard_ap2.cli verify-stdin`) with `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8`.

- Both sides enforce strict schemas rejecting extra/unknown fields (`extra="forbid", strict=True` in Pydantic; `#[serde(deny_unknown_fields)]` in Serde).
- Rust populates `Ap2VerificationRequest.evaluation_unix_ts` from `trusted_now` before calling Python.
- `Ap2VerificationResponse` echoes `contract_version`, `request_id`, `tx_id`, `verified: bool`, `error_codes`, `error_detail`, and `extracted_evidence` (including `closed_payment_leaf_hash` and `min_exp_unix_ts`).

### Verification Split: Python Signatures vs. Rust Re-validation

- **Python (`payguard_ap2`)** performs official AP2 cryptographic signature verification (ES256 merchant `checkout_jwt` signatures, SD-JWT / KB-SD-JWT delegation chain signatures, and optional receipt JWT signatures) via `ap2.sdk` and `jwcrypto`.
- **Rust (`ap2_bridge.rs`)** does **not** independently verify every AP2 cryptographic signature; it trusts Python for signature verification over the local Phase 1 boundary, and independently re-validates everything else before allowing a payment:
  1. Checks `contract_version`, `request_id`, `tx_id`, and `ap2_req.evaluation_unix_ts == trusted_now`.
  2. Recomputes `sha256_b64url(checkout_jwt)` natively in Rust and checks equality with `computed_checkout_hash`, `closed_checkout_hash`, `payment_transaction_id`, and `req.checkout_hash`.
  3. Recomputes `closed_payment_leaf_hash` natively in Rust from `payment_mandate_token` and enforces in-memory single-use consumption on `ALLOW`.
  4. Checks exact AP2 mandate `vct` versions and `open_checkout_sd_hash == open_payment_conditional_tx_id` in `AUTONOMOUS` mode.
  5. Recomputes the canonical EC P-256 JWK fingerprint (`sha256_b64url("{crv}:{kty}:{x}:{y}")`) in Rust and verifies it matches the authenticated agent's registered JWK (and merchant key if registered).
  6. Verifies `min_exp_unix_ts` (exclusive per RFC 7519: `trusted_now >= exp` rejected) and `max_iat_unix_ts` against `trusted_now`, and caps permit expiry at `min(trusted_now + mission_permit_ttl, mission_valid_until, ap2_min_exp)` with `expires_at > trusted_now` strictly enforced.
  7. Cross-checks line items, quantities, unit prices, subtotal, final payable total, currency, merchant ID, and payee ID against `AuthorizationRequest` and `MerchantRecord`.
  8. Applies PAYGUARD Mission limits independently — even if a valid `OpenPaymentMandate` permits a higher amount (e.g., ₹2,500), `MISSION_001` (₹1,600 cap / ₹800 per ticket) still `BLOCK`s the transaction.

## Phase 2 Architecture — Agent Registration & Payment Interception Gateway

```text
  [Untrusted AI Agent]        [Administrator]
     │ Bearer pg_agent_...       │ Bearer PAYGUARD_ADMIN_TOKEN
     ▼                           ▼
┌──────────────────────────────────────────────────────────┐
│           Go API Gateway (gateway/, stdlib only)         │
│  GET  /healthz                                           │
│  POST /v1/agents/register                 (Admin only)   │
│  POST /v1/agents/{id}/capabilities/grant  (Admin only)   │
│  POST /v1/agents/{id}/capabilities/revoke (Admin only)   │
│  POST /v1/payments/authorize              (Agent + cap)  │
│  POST /v1/payments/{tx_id}/dispatch       (Agent + cap)  │
│                                                          │
│  - Stores only SHA-256 credential hashes (no raw tokens) │
│  - Strict JSON schema rejects time/decision/permit input │
│  - Fails closed (503) if worker fails; NO auto-restart   │
│  - Never calls any payment provider directly             │
└───────────────────────────┬──────────────────────────────┘
                            │ NDJSON over stdin/stdout
                            │ Contract: payguard.worker.v1
                            ▼
┌──────────────────────────────────────────────────────────┐
│     Persistent Rust Worker (`payguard worker`)           │
│  - One live AuthorizationEngine + SimulatedProvider      │
│  - Wipes hardcoded Phase 1 test agents at startup        │
│  - Independently authenticates agent HMAC credentials    │
│  - Calls trusted_system_unix_ts() on every op            │
│  - Preserves budgets, idempotency, AP2 replay, permits   │
│  - stdout = protocol JSON only; stderr = diagnostics     │
└─────────────┬─────────────────────────────┬──────────────┘
              │ payguard.ap2.v1             │ internal call only
              ▼                             ▼
   [Python AP2 Adapter]          [SimulatedPaymentProvider]
```

### Why the Rust Worker Must Stay Alive

`AuthorizationEngine` stores Mission spend/quantity ledgers, idempotency entries, velocity windows, consumed AP2 Payment Mandate leaf hashes, and permit lifecycle states (`Issued`, `SentToProvider`, `AuthorizedAtProvider`, etc.) in memory. Spawning a fresh `payguard evaluate` process per HTTP request would reset all of those protections on every call. The Go gateway therefore owns a single persistent `payguard worker` child process over NDJSON stdin/stdout and **refuses to silently restart it** on failure (returning `503 WORKER_UNAVAILABLE` instead).

### Phase 2.1 Runtime Lifecycle & Release Packaging

- **Trusted AP2 merchant public keys**: `config/trusted_merchants.json` (synthetic prototype EC P-256 public JWKs only; SHA-256 recorded in `manifest.json`) is loaded into the Rust merchant registry at worker startup. Private key field `"d"` is rejected. Merchants missing a trust anchor fail closed (`BLOCK`, `AP2_VERIFICATION_FAILED`) on AP2 authorization; incoming bundles can never supply their own trust anchor.
- **OS-native orphan-process prevention & narrow startup race**:
  - Windows (`gateway/internal/worker/proc_windows.go`): pre-creates a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before `cmd.Start()` and assigns the Rust worker immediately after `cmd.Start()`. Force-killing or crashing the Go gateway causes the Windows kernel to terminate the worker automatically. *Limitation*: because Go's `os/exec` does not expose `CREATE_SUSPENDED`/`hThread`, a narrow sub-millisecond window exists between `CreateProcessW` and `AssignProcessToJobObject`.
  - Linux (`gateway/internal/worker/proc_linux.go`): configures `Setpgid: true` and `Pdeathsig: SIGKILL` (verified via cross-compilation only).
  - Other Unix / macOS (`gateway/internal/worker/proc_unix.go`): configures `Setpgid: true` process-group kill + stdin EOF exit (verified via cross-compilation only).
- **Bounded shutdown & no silent restart**: `Client` uses a single background `cmd.Wait()` goroutine, closes `stdin` on shutdown, waits up to `shutdownTimeout`, and escalates to `terminateTree`. Crashed/failed workers return `503 WORKER_UNAVAILABLE` until explicit operator restart.
- **Loopback default**: Binds strictly to `127.0.0.1:8080` by default; non-loopback binds emit a warning and fail closed unless `PAYGUARD_ALLOW_EXTERNAL_BIND=true` / `--allow-external-bind` is explicitly passed.
- **Python AP2 optionality**: Non-AP2 transactions run without launching Python; AP2 requests fail closed (`BLOCK`, `AP2_VERIFICATION_FAILED`) if `PAYGUARD_PYTHON_BIN` or the local AP2 venv is absent.
- **Local graceful background shutdown**: On Windows, `payguard-gateway.exe` creates a logon-session-scoped Win32 named event (`Local\PAYGUARD_SHUTDOWN_<PID>`), with zero network exposure or HTTP shutdown endpoint. Both `Ctrl+C` and `stop-payguard.ps1` run the same graceful HTTP drain + Rust worker stdin-EOF exit sequence, escalating to `Stop-Process -Force` only on timeout.
- **Release & source archives**: `scripts/package_release.ps1` emits standalone `dist/PAYGUARD/` (`8.70 MB` extracted, `3.59 MB` ZIP); `scripts/package_source.ps1` emits clean `dist/PAYGUARD-source.zip` (`0.78 MB` extracted, `0.25 MB` ZIP) excluding `target/`, `dist/`, `.git/`, `.venv/`, and caches.

### Phase 2 Prototype Limitations

- **Not universal interception**: Payment tools must be exposed to the AI agent exclusively through the PAYGUARD gateway; arbitrary external AI apps making direct network calls are not intercepted.
- **Process restarts reset state**: Both Go's `auth.Store` and Rust's `AuthorizationEngine` are strictly in-memory. Durable atomic persistence (including `SentToProvider` state and single-use AP2 consumption) requires PostgreSQL transactions before production.
- **No real payment rails or production IPC**: Provider calls hit the test-only `SimulatedPaymentProvider`, and gateway↔worker communication is local stdin/stdout NDJSON rather than mTLS-authenticated distributed RPC.

## Phase 1 Prototype Limitations

- **Local stdin/stdout IPC** is strictly for Phase 1 testing; it does not provide mutual authentication, TLS, isolation across hosts, or process sandboxing.
- **In-memory state only** (not durable across process restarts): Missions, Merchants, spend ledgers, permits (including the pre-provider `SentToProvider` state), velocity windows, approvals, idempotency records, and consumed AP2 Payment Mandate leaf hashes all reset on process restart. The `SentToProvider` state protects against in-process panics/interruptions and prevents blind resends within a running engine instance, but does **not** survive a full process crash/restart. Durable `SentToProvider` state, atomic single-use mandate consumption, idempotency, ledger updates, and future provider-status reconciliation (querying provider status using the original permit/idempotency reference rather than resending) must move to PostgreSQL with atomic transactions before production.
- **No real payment rails**: `SimulatedPaymentProvider` in `payment_lifecycle.rs` is test-only and never touches banks, UPI, or card networks.
- **Synthetic test keys/secrets**: Hardcoded credentials in `fixtures.rs` and deterministically derived EC P-256 keys in `fixtures.py` are strictly for testing.
- **Not production-ready or certified**: No claim of security certification or complete AP2 conformance is made.
