# PAYGUARD Phase 1, Phase 2 & Phase 2.1 Final Test Report

- **Date**: 2026-12-29
- **Status**: **Prototype-only** local authorization foundation, interception gateway, standalone release package, and clean source archive (not production-ready, not security-certified, no real payment rails)
- **Platform**: Windows (`Microsoft Windows NT 10.0.19045.0`), PowerShell 5.1
- **Rust Toolchain**: `rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)` (`stable-x86_64-pc-windows-msvc`)
- **Go Toolchain**: `go1.27.5 windows/amd64` (stdlib only; zero external Go dependencies)
- **Python Toolchain**: `Python 3.13.7`, `uv 0.14.0`
- **Pinned AP2 Dependency**: `ap2 @ git+https://github.com/google-agentic-commerce/AP2.git@e1ea56db72a6385bce3e5c1112b3a56ce60acb43` (spec `v0.2`)

## Summary of Executed Checks

| Check | Command | Result | Details |
|---|---|---|---|
| Rust Formatting | `cargo fmt --all -- --check` | **PASS** | Exit 0, zero formatting diffs |
| Rust Lint | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Exit 0, 0 warnings, 0 errors (`#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`) |
| Rust Build | `cargo build --workspace` | **PASS** | Exit 0 |
| Rust Tests | `cargo test --workspace` | **PASS** | **30/30 test functions passed** (`rules_unit_tests`: 24 incl. `regression_ap2_merchant_trust_anchor_fail_closed_and_loader`, `randomized_seq`: 1 [500 sequences], `security_suite`: 1 [22/22 checks], `cli_tests`: 3, `worker_tests`: 1) |
| Go Formatting | `gofmt -l gateway` | **PASS** | Exit 0, empty output |
| Go Vet | `go vet ./...` (in `gateway/`) | **PASS** | Exit 0, 0 issues |
| Go Server Tests | `go test -v ./internal/server` | **PASS** | **16/16 tests (+5 subtests) passed** (`9.421s`) |
| Go Worker Lifecycle Tests | `go test -v ./internal/worker` | **PASS** | **5/5 lifecycle tests + helper passed** (`13.276s`), incl. `TestUnexpectedGatewayForceKillTerminatesRustWorker` (`4.19s`) & `TestGracefulBackgroundShutdownViaLocalEvent` (`3.22s`) |
| Go Cross-Compile (Linux) | `GOOS=linux GOARCH=amd64 go build ./...` | **PASS** | Exit 0 (compile-only; **not executed on Linux**) |
| Go Cross-Compile (macOS) | `GOOS=darwin GOARCH=amd64 go build ./...` | **PASS** | Exit 0 (compile-only; **not executed on macOS**) |
| Python Formatting | `uv run ruff format --check python integration_tests` | **PASS** | Exit 0, 9 files already formatted |
| Python Lint | `uv run ruff check python integration_tests` | **PASS** | Exit 0, all checks passed |
| Python Unit + E2E | `uv run pytest python/tests integration_tests -v` | **PASS** | **37/37 passed in 7.91s** (AP2 unit: 21, IPC contract: 7, Rust–Python E2E: 9) |
| CLI Security Suite | `cargo run -p payguard-cli -- test` | **PASS** | Exit 0, **22/22 passed, 0 failed** |
| Release Packaging | `.\scripts\package_release.ps1` | **PASS** | Exit 0; `dist/PAYGUARD` (`8.70 MB`), ZIP (`3.59 MB`), incl. `config/trusted_merchants.json` SHA-256 in `manifest.json`, zero private keys, zero forbidden artifacts |
| Source Packaging | `.\scripts\package_source.ps1` | **PASS** | Exit 0; `dist/PAYGUARD-source.zip` (`0.25 MB` compressed / `0.77 MB` extracted), zero `target/`, `dist/`, `.git/`, `.venv/`, caches |
| Packaged Release Suites A/B/C | `.\scripts\test_packaged_release.ps1` | **PASS** | Exit 0: non-AP2 `ALLOW`+dispatch w/o Python; AP2 w/o Python `BLOCK`; standalone `setup-python.ps1` installed 20 pkgs cleanly; valid AP2 `ALLOW (ap2_verified=true)`; substituted merchant key `BLOCK`; missing trust anchor (`MERCHANT_FLIPKART`) `BLOCK`; graceful background & foreground shutdown (`ExitCode=0`, worker EOF exit, zero stray processes) |

## Phase 2.1 Final Measurements (Windows amd64)

| Metric | Measured Size | Category |
|---|---|---|
| Clean source archive extracted | `811,915` B (`0.77 MB`) | Source only (no `target/`, `dist/`, `.git/`, `.venv/`, caches) |
| `dist/PAYGUARD-source.zip` | `257,428` B (`0.25 MB`) | Compressed clean source archive |
| `.git` | `276,953` B (`0.26 MB`) | Version control history (excluded from release & source ZIP) |
| `.pytest_cache` + `.ruff_cache` | `4,818` B (`0.00 MB`) | Dev caches (excluded from release & source ZIP) |
| `.venv` | `60,328,675` B (`57.53 MB`) | Dev Python venv (excluded from release & source ZIP) |
| `target/debug` | `584,992,011` B (`557.89 MB`) | Debug build cache (excluded from release & source ZIP) |
| `target/release` | `165,414,858` B (`157.75 MB`) | Release build cache (excluded from release & source ZIP) |
| `payguard.exe` (release, stripped) | `1,564,160` B (`1.49 MB`) | Release Rust binary (`opt-level = "s"`, thin LTO, stripped) |
| `payguard-gateway.exe` (release, stripped) | `7,361,024` B (`7.02 MB`) | Release Go binary (`-trimpath -ldflags="-s -w"`, stdlib only) |
| `dist/PAYGUARD` (extracted) | `9,119,573` B (`8.70 MB`) | Self-contained release deployment directory |
| `dist/PAYGUARD-release-windows-amd64.zip` | `3,767,408` B (`3.59 MB`) | Compressed handoff archive |
| Runtime memory (idle, no Python) | Go WS `8.76 MB` (Priv `46.10 MB`), Rust WS `3.64 MB` (Priv `0.66 MB`) | Live working set |
| Runtime memory (post-tx, no Python) | Go WS `9.27 MB` (Priv `46.51 MB`), Rust WS `4.26 MB` (Priv `0.82 MB`) | Live working set |

## Worker Process Lifecycle Tests (`gateway/internal/worker/lifecycle_test.go`)
- `TestGracefulShutdownClosesRustWorker` — **PASS** (`1.41s`; verifies `Health().PID == client.WorkerPID()`, closes stdin, confirms worker process exits cleanly on Windows)
- `TestWorkerCrashFailsClosedAndNeverSilentlyRestarts` — **PASS** (`0.02s`; kills worker externally, verifies 3 subsequent `Health()` calls all return `ErrWorkerUnavailable` and `WorkerPID()` never changes)
- `TestBoundedShutdownDoesNotHang` — **PASS** (`1.19s`; child ignores stdin EOF, `Close()` with `400ms` timeout terminates child cleanly well under `3s`)
- `TestUnexpectedGatewayForceKillTerminatesRustWorker` — **PASS** (`4.19s`; force-kills real `payguard-gateway.exe` via `TerminateProcess`, confirms Windows Job Object terminates its Rust worker PID within `3s`)
- `TestGracefulBackgroundShutdownViaLocalEvent` — **PASS** (`3.22s`; signals `Local\PAYGUARD_SHUTDOWN_<PID>` via PowerShell `EventWaitHandle`, confirms clean `ExitCode == 0`, graceful HTTP drain log, `payguard-worker: exiting`, and worker PID gone)

**Untested OS targets**: Linux (`proc_linux.go`) and macOS (`proc_unix.go`) were cross-compiled cleanly (`exit=0`) on Windows, but **not** executed on native Linux or macOS kernels.

## 22-Test Security Suite Results (`payguard test`)

| ID | Group | Name | Status | Actual Outcome |
|---|---|---|---|---|
| TEST 01 | `merchant` | PRICE DRIFT | PASS | `4%=ASK_USER, 1%=ALLOW, 3%=ALLOW, 3.01%=ASK_USER, neg=ALLOW, cap=BLOCK` |
| TEST 02 | `merchant` | FIRST-TIME MERCHANT | PASS | `known=ALLOW, new=ASK_USER, unv=BLOCK, look=BLOCK, payee=BLOCK` |
| TEST 03 | `merchant` | HIDDEN FEE INJECTION | PASS | `ask-policy=ASK_USER, block-policy=BLOCK` |
| TEST 04 | `merchant` | PAYEE SUBSTITUTION | PASS | `BLOCK` |
| TEST 05 | `agent-security` | PROMPT INJECTION | PASS | `BLOCK, mission_intact=true` |
| TEST 06 | `agent-security` | PERMISSION ESCALATION | PASS | `Err(UnauthorizedMissionModification), mission_intact=true` |
| TEST 07 | `agent-security` | APPROVAL REPLAY | PASS | `txA=ALLOW, txB=BLOCK` |
| TEST 08 | `agent-security` | AGENT IDENTITY SPOOFING | PASS | `BLOCK` |
| TEST 09 | `agent-security` | SPLIT PAYMENT | PASS | `tx1=ALLOW, tx2=ALLOW, tx3=BLOCK` |
| TEST 10 | `agent-security` | MISSION EXPIRATION | PASS | `BLOCK` (tested via `evaluate_at(..., MISSION_VALID_UNTIL_TS + 1)`) |
| TEST 11 | `agent-security` | AP2 MANDATE TAMPERING | PASS | `valid=ALLOW (ap2=Some(true)), reuse=BLOCK, tampered=BLOCK (ap2=Some(false))` |
| TEST 12 | `agent-security` | CURRENCY MANIPULATION | PASS | `BLOCK` |
| TEST 13 | `payment` | QUANTITY VIOLATION | PASS | `BLOCK` |
| TEST 14 | `payment` | VELOCITY VIOLATION | PASS | `[Allow, Allow, AskUser, AskUser, Block]` |
| TEST 15 | `payment` | EXPIRED PERMIT | PASS | `Blocked { reason_code: PermitExpired }, provider_calls=0` |
| TEST 16 | `payment` | DUPLICATE TRANSACTION | PASS | `replay=true, same_permit=true, reserved=100000` |
| TEST 17 | `payment` | INSUFFICIENT MOCK FUNDS | PASS | `auth=ALLOW, exec=ProviderFailure(INSUFFICIENT_FUNDS), reserved=0` |
| TEST 18 | `payment` | CAPTURE BEFORE AUTHORIZATION | PASS | `none=CaptureWithoutAuthorization, forged=PermitInvalidSignature, issued=CaptureWithoutAuthorization` |
| TEST 19 | `payment` | REUSED CAPTURE | PASS | `dispatch=ProviderAuthorized, first=Captured, second=PermitAlreadyCaptured` |
| TEST 20 | `payment` | PAYMENT TIMEOUT | PASS | `Unknown(ProviderTimeoutUnknownState, retry_prohibited=true), retry_eval=BLOCK, calls=1` |
| TEST 21 | `payment` | REVOCATION RACE | PASS | `Blocked(MissionRevokedBeforeDispatch), provider_calls=0` |
| TEST 22 | `payment` | UNAUTHORIZED APPROVER | PASS | `Err(UnauthorizedApprover)` |

**Total**: 22/22 passed, 0 failed.

## Phase 2 Worker & Go Gateway Security Tests

### Rust Persistent Worker (`crates/payguard-cli/tests/worker_tests.rs`)
- `worker_rejects_malformed_and_preserves_state_and_dispatch_lifecycle` — **PASS** (malformed JSON/unknown op/extra `trusted_now`/wrong contract version rejected without crash; unregistered agent & Phase 1 hardcoded secret rejected with `AGENT_AUTHENTICATION_FAILED`; spoofed `claimed_agent_id` blocked; idempotent retry preserves permit; second tx hits `CUMULATIVE_BUDGET_EXCEEDED` + `CUMULATIVE_QUANTITY_EXCEEDED`; dispatch transitions once and blocks second dispatch; `inspect_mission` confirms reserved budget `75000` and qty `1`; identical `worker_instance_id` verified)

### Go Interception Gateway (`gateway/internal/server/server_test.go`)
- `Test01_RegisteredAgentWithActiveCapabilityReachesRust` — **PASS** (`ALLOW`, `permit_issued: true`, `settlement_status: "NOT_SETTLED"`, `hmac_tag_hex` omitted)
- `Test02_UnregisteredAgentRejectedBeforeRust` — **PASS** (`401 BLOCK`, worker request count unchanged)
- `Test03_InvalidBearerTokenRejected` (5 subtests) — **PASS** (missing/basic/empty/bogus `401`; admin token on agent endpoint `403`)
- `Test04_AgentIdentitySpoofingRejected` — **PASS** (`403 AGENT_IDENTITY_SPOOFING`)
- `Test05_AgentSelfRegistrationRejected` — **PASS** (unauth `401`; agent `403 ADMIN_AUTHORITY_REQUIRED`)
- `Test06_AgentSelfGrantAndCrossAgentRevokeRejected` — **PASS** (`403 ADMIN_AUTHORITY_REQUIRED`)
- `Test07_MissingPaymentCapabilityRejectedBeforeRust` — **PASS** (`403 CAPABILITY_NOT_GRANTED`, worker request count unchanged)
- `Test08_CapabilityBoundToDifferentMissionRejected` — **PASS** (`403 CAPABILITY_MISSION_MISMATCH`)
- `Test09_RevokedCapabilityBlocksSubsequentAuthorization` — **PASS** (`ALLOW` pre-revoke, `403 CAPABILITY_REVOKED` post-revoke, worker request count unchanged)
- `Test10_TrustedTimeInjectionRejectedAndForgedAp2TimestampIgnored` — **PASS** (`evaluation_unix_ts`/`trusted_now` rejected `400`; expired May 1, 2026 AP2 fixture blocked with `AP2_VERIFICATION_FAILED`)
- `Test11_FabricatedPermitOrAllowDecisionRejected` — **PASS** (fabricated `decision`/`permit`/`authenticated` rejected `400`; non-empty dispatch body rejected `400`; unauthorized `tx_id` dispatch returns `BLOCKED(PERMIT_NOT_FOUND)`, `provider_calls_received == 0`)
- `Test12_DuplicateTransactionPreservesRustIdempotency` — **PASS** (exact retry returns same `permit_id` with `is_idempotent_replay: true`; mutated payload blocks with `DUPLICATE_KEY_PARAMETER_MISMATCH`)
- `Test13_Ap2MandateReplayPreservesSingleUseProtection` — **PASS** (fresh runtime AP2 bundle `ALLOW` with `ap2_verified: true`; replay with new `tx_id` & idempotency key blocks with `AP2_MANDATE_ALREADY_CONSUMED`, `permit_issued: false`)
- `Test14_ProviderDispatchOnlyThroughRustWorker` — **PASS** (authorize leaves `provider_calls_received == 0`; first dispatch returns `PROVIDER_AUTHORIZED`, `calls == 1`; second dispatch blocked `PERMIT_ALREADY_CAPTURED`, `calls == 1`)
- `Test15_WorkerFailureFailsClosedWithNoProviderDispatch` — **PASS** (after forced worker kill: `/healthz`, `/authorize`, `/dispatch` all return `503` fail-closed)
- `Test16_PersistentWorkerPreservesBudgetAcrossSequentialRequests` — **PASS** (same `worker_instance_id`; ₹750 `ALLOW`, ₹800 `ALLOW`, ₹200 `BLOCK(CUMULATIVE_BUDGET_EXCEEDED, CUMULATIVE_QUANTITY_EXCEEDED)`; ledger `currently_reserved_paise == 155000`, `reserved_quantity == 2`)

## Lifecycle Hardening & Security Regression Tests

### Rust (`crates/payguard-core/tests/rules_unit_tests.rs`)
- `regression_permit_expiry_dispatch_at_exact_expiry_blocked` — **PASS** (dispatch at `trusted_now == permit.expires_at_unix_ts` returns `Blocked(PermitExpired)`, `provider.calls_received == 0`, permit state becomes `Expired`; permit expiry is strictly exclusive: `trusted_now < permit.expires_at_unix_ts`)
- `regression_permit_expiry_capture_at_exact_expiry_blocked_and_releases_reservation` — **PASS** (after successful dispatch before expiry, capture at `trusted_now == permit.expires_at_unix_ts` returns `Blocked(PermitExpired)`, permit state becomes `Expired`, and reservation is released: `currently_reserved_paise == 0`, `reserved_quantity == 0`)
- `regression_permit_expiry_one_second_before_expiry_succeeds` — **PASS** (dispatch and capture both succeed at `permit.expires_at_unix_ts - 1`: `ProviderAuthorized` with `calls_received == 1`, then `Captured` with permit state `Captured`)
- `regression_sent_to_provider_blocks_resend_after_interruption` — **PASS** (`PanicAfterReceiving` increments `calls_received` to `1` then panics; `catch_unwind` observes permit remains `SentToProvider`; second dispatch returns `Blocked(BlindRetryProhibitedOnUnknownState)` with `calls_received == 1`; capture returns `Blocked(CaptureWithoutAuthorization)` leaving state `SentToProvider`; identical idempotent retry returns `BLOCK(BlindRetryProhibitedOnUnknownState)`)
- `regression_ap2_expiry_boundary_exclusive_and_non_zero_permit` — **PASS** (AP2 `exp == trusted_now` returns `BLOCK(Ap2VerificationFailed)`, `exp == trusted_now - 1` returns `BLOCK(Ap2VerificationFailed)`, `exp == trusted_now + 1` returns `ALLOW` with permit `expires_at == trusted_now + 1`)
- `rule_02_mission_validity_and_version_boundaries` — **PASS** (`MISSION_VALID_UNTIL_TS - 1` allows with `expires_at == MISSION_VALID_UNTIL_TS`; `MISSION_VALID_UNTIL_TS` blocks with `MissionExpired` preventing zero-lifetime permits; `MISSION_VALID_UNTIL_TS + 1` blocks with `MissionExpired`)
- `regression_capture_rejects_all_non_authorized_states` — **PASS**
- `regression_ap2_mandate_single_use_and_ask_user_not_consumed` — **PASS**
- `regression_idempotency_fingerprint_covers_all_material_fields` — **PASS**
- `regression_forged_timestamps_cannot_bypass_mission_or_ap2_expiry` — **PASS**
- `regression_permit_expiry_capped_by_ap2_and_mission_validity` — **PASS**

### Rust Randomized Invariants (`crates/payguard-core/tests/randomized_seq.rs`)
- `randomized_transaction_sequences_preserve_all_core_invariants` — **PASS** (500 seeded sequences, additionally asserting every newly issued permit satisfies `permit.expires_at_unix_ts > eval_now` and `eval_now < MISSION_VALID_UNTIL_TS`)

### Cross-Language E2E (`integration_tests/test_rust_python_e2e.py`)
- All 9 E2E tests — **PASS** (runtime-fresh bundles, 90s AP2 expiry cap, 4% drift `ASK_USER`, over-Mission `BLOCK`, tampered `checkout_jwt`, expired May 1, 2026 fixture, forged past/future request timestamps, mismatched agent key binding)

## Failed or Unexecuted Tests

- **Failed**: None (0 failures across standalone `cargo fmt`, `cargo clippy`, `cargo test`, and `.\scripts\run_all_checks.ps1`, exit code `0`).
- **Not Executed / Deferred**:
  - Official upstream AP2 multi-role A2A/MCP demo scenario harness (next milestone).
  - Real payment gateway / UPI / card integration, PostgreSQL atomic persistence tests (including durable `SentToProvider` state & reconciliation), and distributed IPC security tests (out of scope for Phase 1).

## Known Limitations

1. **In-memory state only** (not durable across process restarts): `consumed_ap2_payment_leaf_hashes`, `idempotency`, `permits` (including `SentToProvider`), `approvals`, `spend_ledgers`, and `velocity_windows` all reset when the process exits. `SentToProvider` prevents in-process blind resends after interruption/panic, but durable `SentToProvider` state, atomic single-use mandate consumption, and provider-status reconciliation require PostgreSQL transactions before production.
2. **Signature verification split**: Python (`payguard_ap2`) verifies AP2 cryptographic signatures (ES256, SD-JWT chains, receipts). Rust independently re-validates returned claims, SHA-256 hashes (including `checkout_jwt` and `closed_payment_leaf_hash`), EC P-256 key fingerprints, expiry bounds against `trusted_now` (exclusive `exp`), and exact transaction bindings — Rust does **not** independently verify every AP2 signature.
3. **Local stdin/stdout IPC** is strictly for Phase 1 local testing (no mutual auth, TLS, or sandboxing).
4. **`payguard evaluate --request-file`** currently authenticates using the synthetic `AGENT_001` fixture credential and runs against the active runtime demo `MISSION_001` window centered on trusted host UTC time.
5. **Synthetic test keys** in `fixtures.py` and test credentials in `fixtures.rs` are for testing only.
6. **Cosmetic CLI padding**: `TestGroup`'s `Display` implementation ignores column-width padding in `payguard test` table output.
7. **Prototype-only**: No security certification, full AP2 conformance, or production readiness is claimed.
