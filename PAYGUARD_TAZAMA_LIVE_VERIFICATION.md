# PAYGUARD — Live Tazama v4.0.0 Deployment Verification

**Verification Status:** **VERIFIED (PASS)** — Actual pinned Tazama `v4.0.0` Docker stack deployed cleanly, end-to-end PAYGUARD → Tazama `v4.0.0` → NATS → PAYGUARD Rust authorization transaction completed and correlated, post-payment `pacs.002.001.12` feedback evaluated live, core enforcement authority invariant proven, and all 6 live failure-handling modes verified fail-closed with zero permits and zero payment provider calls.

**Scope Note:** This report records live verification evidence only. Existing overall security reports (e.g., `docs/TEST_REPORT.md`) were not modified.

---

## 1. Executive Summary

| Check Category | Status | Summary |
|---|---|---|
| Live Tazama v4.0.0 Docker deployment (12 containers) | **PASS** | All 11 pinned images pulled; 12/12 containers healthy/running with zero restarts (~455.8 MiB total RAM). |
| NATS connectivity & service subscriptions | **PASS** | `GET /healthz` returned `{"status":"ok"}`; all required Tazama subjects active in `/subsz?subs=1`. |
| Live `TestLiveTazamaV4Integration` | **PASS** | `pacs.008.001.10` + `pacs.002.001.12` (`ACCP`) accepted, processed through rules `EFRuP@4.0.0`/`901@4.0.0`/`902@4.0.0`, typology `999-901-902@4.0.0`, `event-adjudicator`, and `relay-ea` → `payguard.tazama.adjudication` in 1.11s. |
| End-to-end PAYGUARD transaction (`TestLiveTazamaV4_EndToEndAndAuthorityInvariant`) | **PASS** | Legitimate purchase traversed live Tazama v4.0.0 (`NALT`, score `200.00`, mapped to `CLEAR`), Rust `ALLOW`, permit issued, mock dispatch & capture, PAYGUARD `risk_evaluations` persisted, audit chain `valid=true`. |
| Core authority invariant (Tazama `CLEAR` cannot override `BLOCK`) | **PASS** | Over-budget request rejected by gateway and directly via Rust `EvaluateAuthoritative` even when supplied real live Tazama `CLEAR` evidence (`eval_id=01a2c3cd-3f54-76dc-bdc7-f4c348cbb196`). |
| Post-payment `pacs.002.001.12` lifecycle feedback | **PARTIAL** | Both `PROVIDER_AUTHORIZED` (`ACSP`) and `CAPTURED` (`ACCC`) returned HTTP 200 and produced distinct `evaluation.evaluation` rows (`ACCC` triggered rule-901/902 `.01` with `indpdntVarbl: 1`). However, Tazama v4.0.0's `raw_history.pacs002` and `event_history.transaction` primary keys retain only the initial `ACCP` row per `(endToEndId, tenantId)`. |
| Live failure handling (6 scenarios) | **PASS** | Malformed result, mismatched correlation, replayed real `evaluationID`, adjudicator pause timeout, TMS pause unavailable, and NATS pause unavailable all failed closed (`BLOCK`, `permit_issued=false`, `prov_delta=0`). Outage scenarios verified recovery after unpause. |
| Security, network isolation & log hygiene | **PASS** | Host ports bound to `127.0.0.1` only (`5000`, `4222`, `8222`); `tazama-postgres` and `tazama-valkey` internal-only; 0 secret/token hits across all container logs. |
| Non-live regression checks (`gofmt`, `go vet`, unit/server tests) | **PASS** | `gofmt -l gateway` empty, `go vet ./...` exit 0, `internal/tazama` and `TestBatch3` server tests exit 0. |

**Overall Verdict:** Actual Tazama `v4.0.0` deployment and end-to-end PAYGUARD integration **ARE VERIFIED**.

---

## 2. Deployment Environment

- **Workspace:** `c:\dev\payguard` (branch `main`, Windows PowerShell 5.1)
- **Container Engine:** Docker Engine `29.10.2` (Linux x86_64 VM, `3.735 GiB` RAM)
- **Orchestrator:** Docker Compose `v5.8.1`
- **Compose File:** `tazama/docker-compose.tazama.yml`
- **Isolation:**
  - Dedicated Docker bridge network (`tazama_tazama_net`).
  - Dedicated PostgreSQL 18 instance (`payguard-tazama-postgres`) and named volume (`tazama_tazama_pgdata`), completely separate from PAYGUARD's authoritative PostgreSQL database.
  - Valkey (`payguard-tazama-valkey`) is strictly internal to Tazama (not added to PAYGUARD core).
  - Peak observed memory across all 12 containers after live E2E + failure tests: **455.8 MiB / 3.735 GiB**.

---

## 3. Actual Tazama Version and Components

All images pinned to upstream `tazama-lf/tazama-stack@v4.0.0` release tags (digest verified via `docker images --digests`):

| Container | Image Tag | Digest (`sha256`) | Host Ports | Final Memory |
|---|---|---|---|---|
| `payguard-tazama-tms` | `tazamaorg/tms-service:4.0.0` | `0c17a1429e071c60f440f1a470e5b84ca1ad3c379b6a0e014b9a86710d8ad245` | `127.0.0.1:5000->3000/tcp` | `49.42 MiB` |
| `payguard-tazama-event-director` | `tazamaorg/event-director:4.0.0` | `7ffaa24179884ae6a73315306379b1221ca72a591d75f37cf7207bc32c454607` | none | `41.57 MiB` |
| `payguard-tazama-event-flow` | `tazamaorg/event-flow:4.0.0` | `2817b46d60ebf7d6187e5e2dc4d6e4fefa4ec1216c719b9fb2463f8df25fbd61` | none | `37.88 MiB` |
| `payguard-tazama-rule-901` | `tazamaorg/rule-901:4.0.0` | `eb448b7f7d4629c16a1571d1e30c0b208c9af69d94183a1b38af1c23c90877cd` | none | `41.84 MiB` |
| `payguard-tazama-rule-902` | `tazamaorg/rule-902:4.0.0` | `9f1c0be0ab624dd6443f0a21ee8b47442c35caae009d782edafbbcfaa0f39bd5` | none | `36.01 MiB` |
| `payguard-tazama-typology-processor` | `tazamaorg/typology-processor:4.0.0` | `7ed31206975e3b6c94273ba4c576b515b99ee090fb82d247816c96172c07aea0` | none | `40.56 MiB` |
| `payguard-tazama-event-adjudicator` | `tazamaorg/event-adjudicator:4.0.0` | `ba2184202f4f43f28b5fba4e1c0cc7b8a2f24c4c212c58d21d4ee55b25de6df0` | none | `38.03 MiB` |
| `payguard-tazama-relay-ea` | `tazamaorg/relay-service-integration-nats:4.0.0` | `d2c5b4b8ba2afb52907696f8b68017f6f992a5072e06cc732bb05e6bb7aefc7c` | none (`3000/tcp` internal) | `57.02 MiB` |
| `payguard-tazama-relay-tp` | `tazamaorg/relay-service-integration-nats:4.0.0` | `d2c5b4b8ba2afb52907696f8b68017f6f992a5072e06cc732bb05e6bb7aefc7c` | none (`3000/tcp` internal) | `50.01 MiB` |
| `payguard-tazama-nats` | `nats:2.10.24-alpine` | `fd981e2ab99000964bd15286054e61fcc445732fd907db039f260fc0b824b314` | `127.0.0.1:4222->4222/tcp`, `127.0.0.1:8222->8222/tcp` | `6.051 MiB` |
| `payguard-tazama-valkey` | `valkey/valkey:7.2.5` | `57361de39073ea1ef5e7bcfd8068871b21c0a197f01d460e15511f27070fc49b` | none (`6379/tcp` internal) | `3.48 MiB` |
| `payguard-tazama-postgres` | `postgres:18` | `6ffe8a1f493d046f17c6ba72238347d9b9c63bf90d1dd385ecee394942eaf8bc` | none (`5432/tcp` internal) | `53.96 MiB` |

---

## 4. Deployment and Health-Check Results

| Component / Endpoint | Check | Result | Evidence |
|---|---|---|---|
| `payguard-tazama-tms` | Docker healthcheck (`node` exec fetch `/health`) | **PASS** | `Up ... (healthy)`, `GET http://127.0.0.1:5000/health` → `{"status":"UP"}` |
| `payguard-tazama-nats` | Docker healthcheck (`wget /healthz`) | **PASS** | `Up ... (healthy)`, `GET http://127.0.0.1:8222/healthz` → `{"status":"ok"}` |
| `payguard-tazama-postgres` | Docker healthcheck (`pg_isready -d configuration`) | **PASS** | `Up ... (healthy)` |
| `payguard-tazama-valkey` | Docker healthcheck (`valkey-cli ping`) | **PASS** | `Up ... (healthy)` |
| 8 worker/relay containers | Container stability (`docker compose ps`) | **PASS** | All `Up`, zero restarts, no Docker healthcheck defined upstream |
| NATS subscriptions | `GET http://127.0.0.1:8222/subsz?subs=1` | **PASS** | Active subjects: `event-director`, `sub-rule-901@4.0.0`, `pub-rule-901@4.0.0`, `sub-rule-902@4.0.0`, `pub-rule-902@4.0.0`, `sub-rule-EFRuP@4.0.0`, `pub-rule-EFRuP@4.0.0`, `typology-999-901-902@4.0.0`, `investigation-service`, `interdiction-service-tp`, `service-channel` (×3) |
| Tazama `configuration.network_map` | `psql -d configuration` | **PASS** | Active map `4.0.0` (`tenantId: "DEFAULT"`) routing `pacs.002.001.12` (`004@4.0.0`) → typology `999-901-902@4.0.0` with rules `EFRuP@4.0.0`, `901@4.0.0`, `902@4.0.0` |
| Host network exposure | `docker ps` port bindings | **PASS** | Loopback-only (`127.0.0.1:5000`, `127.0.0.1:4222`, `127.0.0.1:8222`); zero `0.0.0.0` bindings; zero host ports on postgres/valkey |
| Log hygiene scan | Regex scan across all 12 containers' logs | **PASS** | `0` hits for `pg_sess_`, `Bearer `, `PRIVATE KEY`, `testAdminToken`, `b2-appr`, `b2-pmt`, `b2-enc`, `b2-agt`, `payguard_app` |

---

## 5. End-to-End Transaction Trace

### A. Standalone Adapter Live Test (`TestLiveTazamaV4Integration`) — **PASS** (1.11s)
- `pacs.008.001.10` `MsgId`: `PGMSG8-212a640f70a9d0b85aa7`
- `pacs.002.001.12` `MsgId`: `PGMSG-212a640f70a9d0b85aa7` (`TxSts: "ACCP"`)
- `EndToEndId`: `PGE2E-212a640f70a9d0b85aa7`
- `OrgnlInstrId`: `TX_LIVE_20261229215253`
- Tazama `evaluationID`: `01a2c3ca-bf9b-745c-a1a1-0188e6a0df1e`
- Result: `status: "NALT"`, `typologyResult[0].result: 200` (`alertThreshold: 300`, `interdictionThreshold: 500`), rule results `EFRuP@4.0.0: "none" (wght 0)`, `901@4.0.0: ".x00" (wght 100)`, `902@4.0.0: ".x00" (wght 100)`
- Verified across all 8 pipeline container logs (`tms` → `event-director` → `rule-901` / `rule-902` / `event-flow` → `typology-processor` → `event-adjudicator` → `relay-ea`).

### B. Full PAYGUARD Gateway E2E (`TestLiveTazamaV4_EndToEndAndAuthorityInvariant`) — **PASS** (22.84s)
- **Live health:** `status=ok tms=true nats=true circuit=CLOSED`
- **PAYGUARD `tx_id`:** `TX_LIVE_E2E_215516-f6691008`
- **Correlation identifiers:**
  - `tazama_msg_id`: `PGMSG-5fbb52fee2464dc52e03` (`pacs.008`: `PGMSG8-5fbb52fee2464dc52e03`)
  - `end_to_end_id`: `PGE2E-5fbb52fee2464dc52e03`
  - `tazama_evaluation_id`: `01a2c3cd-3f54-76dc-bdc7-f4c348cbb196`
  - `pg_eval_id`: `d985cc01-7cde-4182-aa5c-e81c9dc441b4`
- **Risk result persisted in `risk_evaluations`:**
  - `policy_version`: `payguard-tazama-policy-v1`
  - `tazama_status`: `NALT`
  - `typology_score`: `200.00` (`alert_threshold: 300.00`, `interdiction_threshold: 500.00`)
  - `verdict`: `CLEAR`
  - `latency_ms`: `263`
  - `evidence_digest_sha256`: `d920fce1c9296a0d11d03001b74f8e9e6b49f021dcbfce4a43961116dc1de468`
  - `evaluated_at`: `2026-12-29T21:55:37.94Z`
- **Enforcement & lifecycle:**
  - Authorize: `decision=ALLOW`, `permit_issued=true`, `reason_codes=[AUTHORIZED_WITHIN_POLICY]`
  - Dispatch: `outcome=PROVIDER_AUTHORIZED` (`MockProvider`)
  - Capture: `outcome=CAPTURED` (`MockProvider`)
  - Audit verifier: `valid=true`, `total_events=8`
- **Post-payment feedback (`risk_feedback_events` → live Tazama `evaluation.evaluation`):**

| Stage | `iso_tx_sts` | `MsgId` | `delivered` | Tazama `evaluationID` | `901@4.0.0` / `902@4.0.0` Result |
|---|---|---|---|---|---|
| Pre-auth (screening) | `ACCP` | `PGMSG-5fbb52fee2464dc52e03` | N/A (screening) | `01a2c3cd-3f54-76dc-bdc7-f4c348cbb196` | `.x00` (`indpdntVarbl: 0`) |
| `PROVIDER_AUTHORIZED` | `ACSP` | `PGFB-ACSP-5fbb52fee2464dc52e03` | `true` | `01a2c3cd-402c-7008-8576-89f0eede4e19` | `.x00` (`indpdntVarbl: 0`) |
| `CAPTURED` | `ACCC` | `PGFB-ACCC-5fbb52fee2464dc52e03` | `true` | `01a2c3cd-40cd-743e-9c25-93f54ad0274d` | `.01` (`indpdntVarbl: 1`) |

This confirms live Tazama `v4.0.0` treats `ACCP` and `ACSP` as non-settled (`.x00`, `indpdntVarbl: 0`) and only evaluates `CAPTURED` (`ACCC`) as settled (`.01`, `indpdntVarbl: 1`).

**DB Nuance Observed:** In `payguard-tazama-postgres`, `event_history.transaction` contained only the `pacs.008` and initial `pacs.002` (`ACCP`) rows for `PGE2E-5fbb52fee2464dc52e03`, and `raw_history.pacs002` retained only the initial `ACCP` row due to Tazama v4.0.0's primary key (`PRIMARY KEY (endToEndId, tenantId)` / `(endToEndId, txTp, tenantId)`). All three `pacs.002` messages did flow through NATS and persisted distinct `evaluation.evaluation` records.

---

## 6. Risk-Response Verification

- **Correlation check:** `ValidateAndMapCMSRequest` verified `TenantId`, `GrpHdr.MsgId`, `OrgnlInstrId`, `OrgnlEndToEndId`, report timestamp freshness, schema validity, and anti-replay (`HasSeenTazamaEvaluationID`). **PASS**
- **Deterministic score mapping:** With default upstream `network_map` (`901@4.0.0`, `902@4.0.0`, `EFRuP@4.0.0`), clean transactions returned `status: "NALT"` and typology score `200` (`alertThreshold: 300`, `interdictionThreshold: 500`), faithfully mapped to `CLEAR`. No fraudulent classification was fabricated. **PASS**
- **Authority invariant — core `BLOCK` cannot be overridden by live Tazama `CLEAR`:**
  - Case 2a (`TX_LIVE_OVER_215516-f6691008`): Over-budget request rejected by gateway with `decision=BLOCK`, `permit_issued=false`, `reason_codes=[UNIT_PRICE_EXCEEDED TOTAL_BUDGET_EXCEEDED CUMULATIVE_BUDGET_EXCEEDED]`, `prov_delta=0`. **PASS**
  - Case 2b (`TX_LIVE_CLEAR_VS_BLOCK_215516-f6691008`): Direct call to Rust `EvaluateAuthoritative` supplying the **real live Tazama `CLEAR` verdict** and `evaluationID=01a2c3cd-3f54-76dc-bdc7-f4c348cbb196` on an over-budget request still returned `rust_decision=BLOCK`, `permit_nil=true`, `reasons=[UNIT_PRICE_EXCEEDED TOTAL_BUDGET_EXCEEDED CUMULATIVE_BUDGET_EXCEEDED]`. **PASS**
- **Isolation of authority:** Tazama has no route, credential, or permission to issue permits or call the payment executor. **PASS**
- **Live adverse/alert score (`ALRT` / interdiction / `EFRuP` block):** **NOT TESTED** against live Docker rules because upstream `tazama-stack@v4.0.0` default config has no pre-seeded blocked entities or historical velocity; `ASK_USER` / `BLOCK` mapping paths remain covered by embedded-NATS unit tests (`gateway/internal/tazama/tazama_test.go`) and Rust boundary tests (`crates/payguard-core/tests/batch3_risk_boundary_tests.rs`).

---

## 7. Failure-Handling Results

All live failure scenarios were executed in `TestLiveTazamaV4_FailureHandling` (55.02s total):

| Scenario | Injection Method | Status | Enforcement Decision | Reason Codes | `permit_issued` | `prov_delta` | Recovery Verified |
|---|---|---|---|---|---|---|---|
| Malformed response | Isolated live NATS subject (`payguard.tazama.verify.fail.*`), matching `MsgId` with missing `evaluationID`/`typologyResult` | **PASS** | `BLOCK` | `[RISK_EVALUATION_FAILED TAZAMA_MALFORMED_RESULT]` | `false` | `0` | N/A |
| Mismatched correlation | Isolated live NATS subject, matching `MsgId` with wrong `OrgnlEndToEndId` | **PASS** | `BLOCK` | `[RISK_EVALUATION_FAILED TAZAMA_CORRELATION_MISMATCH]` | `false` | `0` | N/A |
| Replayed `evaluationID` | Live seed `evaluationID` (`01a2c3cd-7aaf-71af-88eb-77b7ef63f7c5`) replayed on second tx over live NATS | **PASS** | `BLOCK` | `[RISK_EVALUATION_FAILED TAZAMA_REPLAYED_RESULT]` | `false` | `0` | N/A |
| Response timeout | `docker pause payguard-tazama-event-adjudicator`, `EvalTimeout=1.5s` | **PASS** | `BLOCK` | `[RISK_EVALUATION_FAILED TAZAMA_TIMEOUT]` | `false` | `0` | **PASS** (`TX_REC_AFTER_TIMEOUT_215607-27f60598` → `ALLOW`) |
| Tazama TMS unavailable | `docker pause payguard-tazama-tms` | **PASS** | `BLOCK` | `[RISK_EVALUATION_FAILED TAZAMA_UNAVAILABLE]` | `false` | `0` | **PASS** (`TX_REC_AFTER_TMS_215619-21ea40c9` → `ALLOW`) |
| NATS unavailable | `docker pause payguard-tazama-nats` (fresh client) | **PASS** | `BLOCK` | `[RISK_EVALUATION_FAILED TAZAMA_UNAVAILABLE]` | `false` | `0` | **PASS** (`TX_REC_AFTER_NATS_215633-806cda1e` → `ALLOW`) |

No unavailable, timed-out, malformed, mismatched, or replayed result ever became `CLEAR`.

---

## 8. Issues Encountered and Fixes

All fixes were minimal and strictly scoped to deployment/adapter correctness without altering security architecture, fail-closed policy, or dependency versions:

1. **`postgres:18` volume mount path** (`tazama/docker-compose.tazama.yml`):
   - *Symptom:* Container exited with `Mount at /var/lib/postgresql instead of /var/lib/postgresql/data`.
   - *Fix:* Updated mount target from `tazama_pgdata:/var/lib/postgresql/data` to `tazama_pgdata:/var/lib/postgresql`.
2. **Missing `tazama-event-flow` environment variables** (`tazama/docker-compose.tazama.yml`):
   - *Symptom:* Container exited with `Environment variable INTERDICTION_PRODUCER is not defined`.
   - *Fix:* Aligned env vars to upstream `tazama-stack@v4.0.0/core/env/event-flow.env` (`FUNCTION_NAME`, `RULE_NAME`, `RULE_VERSION`, `INTERDICTION_DESTINATION`, `INTERDICTION_PRODUCER`).
3. **`REDIS_AUTH` and `nats-relay-plugin` TLS config under `NODE_ENV: production`** (`tazama/docker-compose.tazama.yml`):
   - *Symptom:* Core services exited on missing `REDIS_AUTH`; relay containers failed looking for `/path/to/ca.pem`.
   - *Fix:* Added `REDIS_AUTH: ""` and set `NODE_ENV: dev` across local Tazama containers to match upstream `tazama-stack@v4.0.0/core/env/*.env`.
4. **TMS HTTP 500 `unique_msgid` violation on `pacs.002` submission** (`gateway/internal/tazama/client.go`):
   - *Symptom:* First live `TestLiveTazamaV4Integration` run failed with `duplicate key value violates unique constraint "unique_msgid"` because `event_history.transaction` enforces `UNIQUE (msgId, tenantId)` and `client.go` reused the same `MsgId` for both `pacs.008` and `pacs.002`.
   - *Fix:* Passed distinct `p8MsgID := "PGMSG8-" + strings.TrimPrefix(msgID, "PGMSG-")` to `BuildPacs008` while keeping `msgID` (`PGMSG-<short>`) for `pacs.002` and `CMSRequest` correlation, sharing `endToEndID` (`PGE2E-<short>`).
5. **Distroless `tms-service` healthcheck stuck at `(health: starting)`** (`tazama/docker-compose.tazama.yml`):
   - *Symptom:* `exec: "/bin/sh": stat /bin/sh: no such file or directory` because `tazamaorg/tms-service:4.0.0` is distroless.
   - *Fix:* Switched healthcheck to exec-form `["CMD", "/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:3000/health')..."]`.

---

## 9. Remaining Limitations

- **Default rule thresholds did not generate live `ALRT` / interdiction decisions:** Under upstream `tazama-stack@v4.0.0` default config, rules `901@4.0.0`/`902@4.0.0` returned score `200` (`NALT`, below `alertThreshold: 300`). Triggering a live adverse decision requires custom velocity history or seeded `EFRuP` entity blocks, which were intentionally not fabricated.
- **`raw_history.pacs002` / `event_history.transaction` single-row-per-`endToEndId` constraint:** Tazama v4.0.0 retains only the first `pacs.002` (`ACCP`) per `(endToEndId, tenantId)` in `raw_history.pacs002` and `event_history.transaction`, although subsequent `ACSP` and `ACCC` feedback messages do complete rule evaluation and persist in `evaluation.evaluation`.
- **Single-node local Docker profile:** No TLS/mTLS between local containers (`NODE_ENV: dev`) and no NATS authentication; acceptable for loopback-only local development (`127.0.0.1`), must be hardened for production deployment.
- **No `docker healthcheck` metadata on 8 upstream worker/relay images:** Health of those containers was verified functionally via NATS `/subsz?subs=1` and end-to-end message flow.
- **Non-live test suite hygiene:** Live Docker tests are gated behind `PAYGUARD_TEST_LIVE_TAZAMA=1` so standard CI/unit runs remain fast and deterministic.

---

## 10. Exact Evidence References

### Files Modified / Added in Verification
- Modified: `tazama/docker-compose.tazama.yml` (exec-form `/nodejs/bin/node` healthcheck + earlier Compose fixes).
- Modified: `gateway/internal/tazama/client.go` (distinct `PGMSG8-` `MsgId` for `pacs.008.001.10`).
- Added: `gateway/internal/server/batch3_live_tazama_verification_test.go` (`PAYGUARD_TEST_LIVE_TAZAMA=1`-gated live E2E, authority invariant, and 6-scenario failure-handling suite).
- Added: `PAYGUARD_TAZAMA_LIVE_VERIFICATION.md` (this report).

### Commands Executed & Results
- `docker compose -f tazama/docker-compose.tazama.yml up -d tazama-tms-service` → `exit 0`; `payguard-tazama-tms` reached `(healthy)`.
- `Invoke-WebRequest http://127.0.0.1:5000/health` → `{"status":"UP"}`.
- `Invoke-WebRequest http://127.0.0.1:8222/healthz` → `{"status":"ok"}`.
- `Invoke-WebRequest "http://127.0.0.1:8222/subsz?subs=1"` → all Tazama subjects active (69 total subs).
- `cd gateway; go test -v -count=1 ./internal/tazama/...` → `PASS` (`ok github.com/payguard/gateway/internal/tazama 4.863s`, live test skipped without flag).
- `$env:PAYGUARD_TEST_LIVE_TAZAMA="1"; cd gateway; go test -v -count=1 -run TestLiveTazamaV4Integration ./internal/tazama/...` → `PASS` (`1.11s`).
- `$env:PAYGUARD_TEST_LIVE_TAZAMA="1"; cd gateway; go test -v -count=1 -timeout 180s -run "TestLiveTazamaV4_" ./internal/server/...` → `PASS` (`81.058s`):
  - `TestLiveTazamaV4_EndToEndAndAuthorityInvariant` (`22.84s`) — `PASS`
  - `TestLiveTazamaV4_FailureHandling/malformed_mismatched_and_replayed_over_live_nats` (`15.49s`) — `PASS`
  - `TestLiveTazamaV4_FailureHandling/response_timeout_and_recovery` (`13.56s`) — `PASS`
  - `TestLiveTazamaV4_FailureHandling/tms_unavailable_and_recovery` (`12.27s`) — `PASS`
  - `TestLiveTazamaV4_FailureHandling/nats_unavailable_and_recovery` (`13.70s`) — `PASS`
- `docker exec payguard-tazama-postgres psql -U postgres -d raw_history ...` → `pacs008_cnt=12`, `pacs002_cnt=11`.
- `docker exec payguard-tazama-postgres psql -U postgres -d evaluation ...` → verified rows for `PGMSG-212a640f70a9d0b85aa7`, `PGMSG-5fbb52fee2464dc52e03`, `PGFB-ACSP-5fbb52fee2464dc52e03`, `PGFB-ACCC-5fbb52fee2464dc52e03`, and all failure/recovery runs.
- `gofmt -l gateway` → `[]` (no unformatted files).
- `cd gateway; go vet ./...` → `exit 0`.
- `cd gateway; go test -count=1 ./internal/tazama/...` → `PASS` (`2.347s`).
- `cd gateway; go test -count=1 -run TestBatch3 ./internal/server/...` → `PASS` (`23.938s`).

### Restart / Cleanup State
- Containers were gracefully stopped with `docker compose -f tazama/docker-compose.tazama.yml stop` (no `-v` flag; all volumes and verification rows preserved).
- To restart later: `powershell -ExecutionPolicy Bypass -File scripts/tazama-up.ps1`.
