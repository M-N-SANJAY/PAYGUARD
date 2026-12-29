# PAYGUARD — Test Evidence Index

**Purpose:** Judge-navigable traceability index mapping every claim in `PAYGUARD_Security_Testing_Validation_Report.tex` and `PAYGUARD_Security_Testing_Validation_Report.md` to exact repository files, test names, identifiers, and evidence maturity classifications.

**Report Date:** 2026-12-30  
**PDF Compilation Note:** No local LaTeX compiler (`pdflatex`, `lualatex`, `xelatex`, `latexmk`, `tectonic`, MiKTeX, TeX Live) is installed on this host. `PAYGUARD_Security_Testing_Validation_Report.pdf` was **not** compiled locally; upload `PAYGUARD_Security_Testing_Validation_Report.tex` to Overleaf (`pdfLaTeX`).

---

## Evidence Maturity Legend

- `Automated Test Executed` — Automated test suite reported executed with passing results.
- `Live Integration Test Executed` — Executed against the live pinned Tazama `v4.0.0` Docker Compose stack.
- `Source-Code Inspection` — Code, SQL migration, or test artifact inspected directly; standalone runtime execution not independently established for that milestone.
- `Not Independently Runtime-Verified` — Reported or implemented artifact lacks independent standalone E2E runtime verification at its milestone boundary.
- `Not Executed` — Intentionally out of scope or unavailable; no result fabricated.

---

## 1. Master Evidence Mapping Table

| Report Section | Claim / Control | Repository File / Evidence Reference | Key Identifiers / Counts | Evidence Type | Status |
|---|---|---|---|---|---|
| 04 — Batch 1 | Rust workspace tests | `crates/payguard-core/tests/*.rs`, `crates/payguard-cli/tests/*.rs`, `docs/TEST_REPORT.md` | `37/37` reported in Batch 1 (prior Phase 1/2/2.1 doc records `30/30`) | Automated Test Executed | PASS |
| 04 — Batch 1 | Python AP2 & IPC tests | `python/tests/test_ap2_verification.py` (21), `python/tests/test_ipc_contract.py` (7), `integration_tests/test_rust_python_e2e.py` (9), `docs/TEST_REPORT.md` | `37/37` passed (`7.91s`) | Automated Test Executed | PASS |
| 04 — Batch 1 | CLI security suite | `crates/payguard-core/tests/security_suite.rs`, `docs/TEST_REPORT.md` | `22/22` (`TEST 01`–`TEST 22`) | Automated Test Executed | PASS |
| 04 — Batch 1 | Go database tests (PostgreSQL 19) | `gateway/internal/db/db_test.go` | `3/3`: `TestMigrationsUpIdempotentStatusAndDown`, `TestLeastPrivilegeRolesAndAuditImmutability`, `TestPostgresRepositoryIdentityKeysNoncesAndAtomicHoldPermitTx` | Automated Test Executed | PASS |
| 04 — Batch 1 | WebAuthn backend tests | `gateway/internal/webauthn/service_test.go` | `2/2`: `TestWebAuthnRegistrationLoginReplayCloneRevokeAndSessions`, `TestWebAuthnConfigProductionFailClosed` | Automated Test Executed | PASS |
| 04 — Batch 1 | Go HTTP server tests | `gateway/internal/server/server_test.go` (16), `gateway/internal/server/batch1_server_test.go` (3) | `19/19` reported passing | Automated Test Executed | PASS |
| 04 — Batch 1 | Go worker lifecycle tests | `gateway/internal/worker/lifecycle_test.go` | `8/8` reported passing | Automated Test Executed | PASS |
| 04 — Batch 1 | Go crypto & canonical tests | `gateway/internal/crypto/crypto_test.go` (4), `crates/payguard-core/tests/batch1_crypto_canonical_tests.rs` (5) | Reported passing in Batch 1 Go packages & Rust suites | Automated Test Executed | PASS |
| 04 — Batch 1 | Packaged release Suites A–D | `scripts/test_packaged_release.ps1`, `docs/TEST_REPORT.md` | Suites A–D reported passing | Automated Test Executed | PASS |
| 04 — Batch 1 | Docker Compose DB verification | N/A | Batch 1 used PostgreSQL 19 locally | Not Executed | NOT TESTED |
| 04 — Batch 2 | Authoritative enforcement migration | `db/migrations/0004_batch2_enforcement_integrity.{up,down}.sql` | Schema inspected; no standalone B2 test count claimed | Source-Code Inspection / Not Independently Runtime-Verified | PARTIAL |
| 04 — Batch 2 | Rust quote & authoritative tests | `crates/payguard-core/tests/batch2_quote_and_authoritative_tests.rs` | 2 test funcs present (`seller_quote_...`, `authoritative_eval_...`) | Source-Code Inspection / Not Independently Runtime-Verified | PARTIAL |
| 04 — Batch 2 | Go durable enforcement tests | `gateway/internal/server/batch2_security_test.go` | 7 test funcs present (`TestBatch2_*`) | Source-Code Inspection / Not Independently Runtime-Verified | PARTIAL |
| 04 — Batch 2 | Audit & state machine tests | `gateway/internal/audit/audit_test.go` (3), `gateway/internal/lifecycle/statemachine_test.go` (1) | Present; tamper/lifecycle later exercised in Attack Arena | Source-Code Inspection / Not Independently Runtime-Verified | PARTIAL |
| 07 — Batch 3 | Attack Arena (full suite) | `gateway/internal/arena/arena_test.go`, `gateway/internal/arena/scenarios_*.go`, `gateway/cmd/payguard-arena/` | `74` total: `61` BLOCKED, `13` DETECTED, `0` FAILED, `0` INCONCLUSIVE; sandbox audit valid (`425` events, `1` checkpoint) | Automated Test Executed | PASS |
| 07 — Batch 3 | Tazama adapter unit/harness tests | `gateway/internal/tazama/tazama_test.go` | 6 non-live tests + 1 live-gated test (`2.347s` non-live regression) | Automated Test Executed | PASS |
| 07 — Batch 3 | Rust risk boundary tests | `crates/payguard-core/tests/batch3_risk_boundary_tests.rs` | 6 test funcs (`clear_evidence_...`, `core_block_cannot_be_overridden_...`, etc.) | Automated Test Executed | PASS |
| 07 — Batch 3 | Gateway RBAC & Arena API test | `gateway/internal/server/batch3_tazama_e2e_test.go` | `TestBatch3RiskHealthAndArenaEndpointsRBAC` (part of `23.938s` `TestBatch3` run) | Automated Test Executed | PASS |
| 08 — Live | 12-container Tazama v4.0.0 deployment | `tazama/docker-compose.tazama.yml`, `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` | 9 Tazama `v4.0.0` services + `nats:2.10.24-alpine`, `valkey/valkey:7.2.5`, `postgres:18`; `~455.8 MiB`, `0` restarts | Live Integration Test Executed | PASS |
| 08 — Live | Health, NATS subs, isolation, log scan | `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` §§4, 10 | `/health`: `UP`; `/healthz`: `ok`; `/subsz?subs=1`: `69` subs; `127.0.0.1` only; `0` secret hits | Live Integration Test Executed | PASS |
| 08 — Live | Standalone live adapter test | `gateway/internal/tazama/tazama_test.go` (`TestLiveTazamaV4Integration`) | `1.11s`; `PGMSG-212a640f70a9d0b85aa7`, `eval_id=01a2c3ca-bf9b-745c-a1a1-0188e6a0df1e`, `NALT`, score `200` | Live Integration Test Executed | PASS |
| 08 — Live | Gateway E2E through live Tazama | `gateway/internal/server/batch3_live_tazama_verification_test.go` (`TestLiveTazamaV4_EndToEndAndAuthorityInvariant`) | `22.84s`; `TX_LIVE_E2E_215516-f6691008`, `eval_id=01a2c3cd-3f54-76dc-bdc7-f4c348cbb196`, `NALT`/`200.00`→`CLEAR`, `ALLOW`, capture, audit `valid=true` (`8` events) | Live Integration Test Executed | PASS |
| 08 — Live | Authority invariant (live `CLEAR` vs `BLOCK`) | `TestLiveTazamaV4_EndToEndAndAuthorityInvariant` Cases 2a & 2b | `TX_LIVE_OVER_215516-f6691008`, `TX_LIVE_CLEAR_VS_BLOCK_215516-f6691008` → `BLOCK`, `permit_nil=true`, `prov_delta=0` | Live Integration Test Executed | PASS |
| 08 — Live | Post-payment `pacs.002` feedback | `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` §5B | `ACSP`: `01a2c3cd-402c-7008-8576-89f0eede4e19` (`.x00`/`0`); `ACCC`: `01a2c3cd-40cd-743e-9c25-93f54ad0274d` (`.01`/`1`); history PK retains initial `ACCP` | Live Integration Test Executed | PARTIAL |
| 08 — Live | Live adverse risk classification (`ALRT`) | `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` §§6, 9 | Upstream default rules return `NALT` for clean tx; not fabricated | Not Executed | NOT TESTED |
| 08 — Live | 6 live failure-handling scenarios | `TestLiveTazamaV4_FailureHandling` (`55.02s`) | Malformed, mismatch, replay (`01a2c3cd-7aaf-71af-88eb-77b7ef63f7c5`), timeout (+ rec.), TMS down (+ rec.), NATS down (+ rec.); all `BLOCK`, `0` permits, `0` provider calls | Live Integration Test Executed | PASS |
| 08 — Fixes | Post-fix regression checks | `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` §10 | `gofmt -l gateway` (`[]`), `go vet ./...` (exit 0), `internal/tazama` (`2.347s`), `TestBatch3` (`23.938s`) | Automated Test Executed | PASS |
| 09 — Scope | Real payment rails & prod mTLS | `packaging/docs/SECURITY_LIMITATIONS.md`, `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` §9 | `MockProvider` only; local `NODE_ENV=dev` Docker profile | Not Executed | NOT TESTED |

---

## 2. Attack Arena Category Source Index (`74` Scenarios)

| Category | Source File | Total | BLOCKED | DETECTED | DETECTED Scenario IDs |
|---|---|---:|---:|---:|---|
| A — Agent Identity & Auth | `gateway/internal/arena/scenarios_auth.go` | 9 | 9 | 0 | — |
| B — Mission & Authorization | `gateway/internal/arena/scenarios_mission.go` | 9 | 9 | 0 | — |
| C — Transaction Integrity | `gateway/internal/arena/scenarios_integrity.go` | 11 | 11 | 0 | — |
| D — Replay & Payment Execution | `gateway/internal/arena/scenarios_execution.go` | 10 | 9 | 1 | `D09` (provider timeout → `UNKNOWN`) |
| E — Prompt Injection | `gateway/internal/arena/scenarios_prompt.go` | 6 | 5 | 1 | `E06` (approval-bypass persuasion → `ASK_USER`) |
| F — Database & Infrastructure | `gateway/internal/arena/scenarios_infra.go` | 12 | 11 | 1 | `F07` (recovery worker interruption) |
| G — Audit Integrity | `gateway/internal/arena/scenarios_audit.go` | 7 | 0 | 7 | `G01`–`G07` (tamper/delete/reorder/insert/rewrite/checkpoint) |
| E2E — Integration Workflows | `gateway/internal/arena/scenarios_e2e.go` | 10 | 7 | 3 | `E2E_01` (legit), `E2E_08` (audit tamper), `E2E_10` (unknown) |
| **Total** | `gateway/internal/arena/` | **74** | **61** | **13** | **0 FAILED, 0 INCONCLUSIVE** |

---

## 3. Exact Live Tazama v4.0.0 Verification Artifacts

- **Primary live report:** `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md`
- **Scoped files updated during live verification:**
  1. `tazama/docker-compose.tazama.yml`
  2. `gateway/internal/tazama/client.go`
  3. `gateway/internal/server/batch3_live_tazama_verification_test.go`
- **Database migrations present:**
  - `db/migrations/0001_roles_and_extensions.{up,down}.sql`
  - `db/migrations/0002_identity_keys_sessions_nonces.{up,down}.sql`
  - `db/migrations/0003_missions_attempts_permits_audit.{up,down}.sql`
  - `db/migrations/0004_batch2_enforcement_integrity.{up,down}.sql`
  - `db/migrations/0005_batch3_tazama_risk_and_arena.{up,down}.sql`
- **Exact live trace IDs:**
  - `TestLiveTazamaV4Integration`: `TX_LIVE_20261229215253` | `PGMSG-212a640f70a9d0b85aa7` | `PGE2E-212a640f70a9d0b85aa7` | `01a2c3ca-bf9b-745c-a1a1-0188e6a0df1e`
  - `TestLiveTazamaV4_EndToEndAndAuthorityInvariant`: `TX_LIVE_E2E_215516-f6691008` | `PGMSG8-5fbb52fee2464dc52e03` / `PGMSG-5fbb52fee2464dc52e03` | `PGE2E-5fbb52fee2464dc52e03` | `01a2c3cd-3f54-76dc-bdc7-f4c348cbb196` | PG `evaluation_id=d985cc01-7cde-4182-aa5c-e81c9dc441b4` | digest `d920fce1c9296a0d11d03001b74f8e9e6b49f021dcbfce4a43961116dc1de468`
  - Post-payment feedback: `PGFB-ACSP-5fbb52fee2464dc52e03` (`01a2c3cd-402c-7008-8576-89f0eede4e19`), `PGFB-ACCC-5fbb52fee2464dc52e03` (`01a2c3cd-40cd-743e-9c25-93f54ad0274d`)
  - Authority invariant: `TX_LIVE_OVER_215516-f6691008`, `TX_LIVE_CLEAR_VS_BLOCK_215516-f6691008`
  - Replay seed evaluationID: `01a2c3cd-7aaf-71af-88eb-77b7ef63f7c5`
  - Recovery tx IDs: `TX_REC_AFTER_TIMEOUT_215607-27f60598`, `TX_REC_AFTER_TMS_215619-21ea40c9`, `TX_REC_AFTER_NATS_215633-806cda1e`
