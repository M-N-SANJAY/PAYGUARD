# PAYGUARD — Repository Integration Map

This document reflects the **actual implemented and wired architecture** across Rust, Go, Python, PostgreSQL, and the React/TypeScript consumer frontend.

## 1. System Architecture & Component Dependency Map

```text
React Consumer UI (web/, http://localhost:5173)
  │  Cookie-less Bearer session (sessionStorage only; zero localStorage tokens)
  │  Vite dev proxy -> /v1, /healthz
  ▼
Go API Gateway (gateway/cmd/payguard-gateway -> gateway/internal/server)
  │  Middleware: security headers, Host allowlist, strict complete-origin CORS, IP rate limit
  ├── WebAuthn/Passkey Service (internal/webauthn)
  │     First-user bootstrap lock (atomic pg_advisory_xact_lock), post-setup 403 REGISTRATION_CLOSED,
  │     authenticated additional-passkey registration, opaque hashed sessions
  ├── PostgreSQL Repository (internal/db: PostgresRepository)
  │     Single pgxpool.Pool (payguard_app least-privilege role), migrations 0001–0006
  │     Tables: users, webauthn_*, sessions, agents, agent_keys, capability_grants,
  │             merchants, merchant_keys, missions, mission_versions, approvals,
  │             payment_attempts, consumed_ap2_mandates, permits, audit_events (+ chain state),
  │             risk_evaluations, risk_feedback_events, attack_arena_runs,
  │             payment_evidence_snapshots, payment_evidence_events
  ├── Persistent Rust Worker (internal/worker -> target/*/payguard.exe worker)
  │     NDJSON stdin/stdout (payguard.worker.v1), OS job/process-group lifecycle guard
  │     Deterministic Rules 1–10 (crates/payguard-core), integer minor-unit arithmetic (paise),
  │     permit HMAC verification, VPEB authorization-time snapshot builder (evidence.rs / jcs.rs)
  │       └── Python AP2 Verifier (python/payguard_ap2 via stdin/stdout subprocess)
  │             Official AP2 SDK v0.2 (commit e1ea56db72a6385bce3e5c1112b3a56ce60acb43)
  │             Required only for requests containing ap2_bundle
  ├── External Risk Evaluator (internal/tazama, optional via PAYGUARD_TAZAMA_ENABLED=true)
  │     Tazama v4.0.0 TMS HTTP + NATS adjudication/interdiction, circuit breaker, pacs.002 feedback
  ├── Simulated Payment Provider (internal/provider) + Recovery Worker (internal/recovery)
  │     Two-step durable SENT commit before external call; leased reconciliation for UNKNOWN/stale
  └── Tamper-Evident Audit Verifier & Checkpoint Anchor (internal/audit, admin-only)
        Ed25519 checkpoint signing to independent HTTP or local file store
```

## 2. End-to-End Execution Paths

### A. Agent Registration & Authority
- Admin registers agent via `POST /v1/agents/register` (Ed25519 public key required in production).
- Gateway persists `agents` + `agent_keys` in PostgreSQL and syncs active agents into the restarted Rust worker at startup.
- Mission owner or admin grants/revokes `payments:create` via `POST /v1/agents/{agent_id}/capabilities/{grant,revoke}`.
- Consumer UI loads `GET /v1/agents` (strictly non-secret fields + user-scoped mission grants and `ACTIVE`/`REVOKED`/`NONE` authority status).

### B. Payment Interception & Authorization
1. Agent sends Ed25519-signed `POST /v1/payments/authorize`.
2. Gateway enforces timestamp skew, nonce uniqueness (`agent_request_nonces`), and capability grant.
3. Optional Tazama preflight executes **outside** any DB row lock.
4. `AuthorizeWithRustTx` / `AuthorizeWithRustAndRiskTx` locks `missions FOR UPDATE`, validates replay/`tx_id`, loads merchant/keys/approval/velocity snapshots, and invokes Rust `evaluate_authoritative`.
5. Rust executes Rules 1–10 (including AP2 bridge re-validation and external risk binding/freshness checks) and returns `ALLOW` / `ASK_USER` / `BLOCK`, permit, and immutable `evidence_snapshot`.
6. PostgreSQL atomically reserves budget/quantity, records `payment_attempts`, consumes AP2 leaf & approval (when used), inserts `permits`, saves `payment_evidence_snapshots`, appends `payment_evidence_events`, and appends hash-chained `audit_events` via `SECURITY DEFINER` RPCs.
7. `POST /v1/payments/{tx_id}/dispatch` and `POST /v1/payments/{tx_id}/capture` re-verify capability and Rust permit HMAC, durably commit `SENT`/`CAPTURE_SENT` before calling the provider, and append lifecycle events.

### C. Consumer Step-Up Decision (Pause / Approve / Cancel)
- Paused `ASK_USER` attempts appear in `GET /v1/payments?status=pending` (enriched with `checkout_hash`, `merchant_name`, `merchant_domain`, `merchant_verification_status`, `agent_name`, `mission_purpose`, `quoted_amount_paise`, `ap2_verified`).
- **Cancel:** `POST /v1/payments/{tx_id}/cancel` transitions `ASK_USER -> ABORTED` (voiding unconsumed approvals) and records VPEB `USER_CANCELLED` + audit `PAYMENT_USER_CANCELLED`.
- **Approve once:** `POST /v1/missions/{mission_id}/approvals` binds a single-use HMAC-signed approval strictly to `tx_id`, `checkout_hash`, `merchant_id`, `payee_id`, `amount_paise`, and `mission_version`, and appends VPEB `USER_APPROVAL_ISSUED` when the paused attempt exists. Re-authorization with `approval_token` consumes the approval and records `USER_APPROVAL_CONSUMED`.

### D. Authentication & Session Security
- Zero pre-provisioned consumer accounts. `GET /v1/auth/enrollment/status` reports `initialized`/`registration_open`/`rp_id`.
- First user enrolls via `POST /v1/auth/webauthn/register/{begin,finish}` under atomic PostgreSQL advisory lock (`pg_advisory_xact_lock`). Once ≥1 credential exists (including revoked ones), unauthenticated registration returns `403 REGISTRATION_CLOSED`.
- Additional passkeys require an active consumer Bearer session on `POST /v1/auth/webauthn/register/{begin,finish}`.
- `PAYGUARD_ADMIN_TOKEN` and agent credentials are strictly rejected (`403`) on consumer routes.

### E. VPEB Evidence Persistence & Export
- Explicit `server.EvidenceStore` interface wired to `*db.PostgresRepository` in `main.go` (no typed-nil, no silent in-memory fallback).
- Startup and `/healthz` verify `payment_evidence_snapshots` and `payment_evidence_events` existence and `payguard_app` `SELECT`/`INSERT` privileges (`ready` | `schema_missing` | `unavailable` | `unconfigured`).
- `GET /v1/permits/{permit_id}/evidence`, `GET /v1/payments/{tx_id}/evidence`, and `GET /v1/evidence/export` verify snapshot SHA-256, RFC 8785 canonical event chain, and owner isolation before emitting JSON (single) or NDJSON (bulk).
- User decision section (Section G) is hydrated from real persisted `approvals` rows and `USER_CANCELLED` events (marked `HASH_ONLY` unless `PAYGUARD_EVIDENCE_SIGNING_KEY` is configured).

## 3. Consumer Frontend API Wiring

| Screen | Live Backend Endpoint(s) |
|---|---|
| `AuthPage` | `GET /v1/auth/enrollment/status`, `POST /v1/auth/webauthn/{register,login}/{begin,finish}` |
| `SettingsPage` | `GET /healthz`, `GET /v1/auth/session`, `POST /v1/auth/session/{rotate,logout}`, `GET /v1/auth/webauthn/credentials`, `POST /v1/auth/webauthn/register/{begin,finish}` (add passkey), `POST /v1/auth/webauthn/credentials/{id}/revoke` |
| `OverviewPage` | `GET /v1/missions`, `GET /v1/payments`, `GET /v1/agents` |
| `MissionsPage` / `MissionFormPage` | `GET /v1/missions`, `POST /v1/missions`, `PATCH /v1/missions/{id}`, `POST /v1/missions/{id}/{approve,pause,resume,revoke}` |
| `ConnectedAssistantsPage` | `GET /v1/agents`, `POST /v1/agents/{id}/capabilities/revoke` |
| `TrustedMerchantsPage` | `GET /v1/merchants` (read-only consumer projection; mutations/keys remain admin-only) |
| `DecisionInboxPage` | `GET /v1/payments` (filtered to `ASK_USER` pending) |
| `PaymentDecisionPage` | `GET /v1/payments/{tx_id}`, `POST /v1/payments/{tx_id}/cancel`, `POST /v1/missions/{id}/approvals` |
| `HardBlockPage` | `GET /v1/payments/{tx_id}`, `POST /v1/agents/{id}/capabilities/revoke` |
| `ActivityPage` / `ExportEvidenceModal` | `GET /v1/payments`, `GET /v1/payments/{tx_id}`, `GET /v1/permits/{permit_id}/evidence`, `GET /v1/payments/{tx_id}/evidence`, `GET /v1/evidence/export` (button label: **Export Activity**; disabled in `dev_preview`) |
| `TransactionDetailPage` | `GET /v1/payments/{tx_id}`, `POST /v1/payments/{tx_id}/reconcile` |
| `ProtectionCenterPage` | `GET /v1/missions`, `GET /v1/agents`, `GET /v1/merchants`, `GET /v1/payments`, `GET /v1/risk/health` |

## 4. Integration Gaps Identified & Resolved in This Mission

| ID | Gap | Resolution |
|---|---|---|
| G1 | No consumer `GET /v1/payments` endpoint (UI relied on manual single-TX lookup) | Added `ListPaymentAttemptsByOwner` + `GET /v1/payments` (owner-scoped) and wired into `AppContext`, `OverviewPage`, `ActivityPage`, `DecisionInboxPage` |
| G2 | No `POST /v1/payments/{tx_id}/cancel` endpoint (UI cancelled locally only; state machine marked `ASK_USER` terminal) | Allowed `ASK_USER -> ABORTED` in `lifecycle/statemachine.go`, added `CancelAskUserAttemptTx` + `POST /v1/payments/{tx_id}/cancel` with approval voiding, VPEB `USER_CANCELLED`, and chained audit event |
| G3 | `PaymentAttemptView` omitted `checkout_hash`, merchant name/domain/verification, agent name, mission purpose, `quoted_amount_paise`, and `ap2_verified` (breaking step-up approval binding from live list) | Enriched `PaymentAttemptView` via `LEFT JOIN merchants/agents` + `response_json` metadata extraction and mapped accurately in `web/src/utils/format.ts` |
| G4 | No consumer `GET /v1/merchants` endpoint (UI showed empty state) | Added non-secret `ConsumerMerchantView` + `GET /v1/merchants` (user-scoped mission/tx associations; admin routes remain isolated) and allowed exact `GET /v1/merchants` in `apiClient.ts` |
| G5 | No consumer `GET /v1/agents` endpoint (UI guessed agent status from Missions and only revoked the first Mission) | Added non-secret `ConsumerAgentView` + `GET /v1/agents` with real `capability_grants` and `authority_status`; updated `ConnectedAssistantsPage` to revoke across all associated user Missions |
| G6 | VPEB Section G (`user_decision`) was not populated from persisted `approvals` or `USER_CANCELLED` events | Appended `USER_APPROVAL_ISSUED` in `CreateTxApprovalTx`, `USER_CANCELLED` in `CancelAskUserAttemptTx`, and hydrated `UserDecisionMeta` in `db/vpeb_repo.go` (without claiming cryptographic non-repudiation) |
| G7 | `PaymentDecisionPage` and `HardBlockPage` failed to hydrate from backend on direct URL reload | Added live `getPaymentAttempt(txId)` hydration on cache miss matching `TransactionDetailPage` |
| G8 | `scripts/run_all_checks.ps1` omitted frontend tests and production build | Added `web` Vitest and `npm run build` checks |

## 5. Intentional Boundaries & Remaining Limitations

- **Payment provider is simulated (`internal/provider/provider.go`):** No live bank, card, or UPI rail integration exists; `CAPTURED` state does not imply bank settlement.
- **VPEB signing is `HASH_ONLY` by default:** Ed25519 signing activates only when `PAYGUARD_EVIDENCE_SIGNING_KEY` is explicitly configured; SHA-256 digests alone do not prevent storage-admin rewrites without signed checkpoints or external anchoring.
- **Standalone CLI & in-memory fallback mode:** `payguard-gateway` without `PAYGUARD_DATABASE_URL` falls back to in-memory dev storage where durable endpoints (`missions`, `payments`, `merchants`, `agents`, `evidence`) explicitly return `501` rather than fabricating data.
- **Admin-only subsystems intentionally not exposed to consumer UI:** Agent registration/key rotation, merchant onboarding/key management, `/v1/audit/*`, and `/v1/arena/*` remain strictly separated from consumer sessions.
- **Tazama v4.0.0 is opt-in (`PAYGUARD_TAZAMA_ENABLED=true`):** Disabled by default in local dev; separate `tazama/docker-compose.tazama.yml` stack.
- **Standalone `packaging/` scripts:** Remain scoped to the prototype release packaging workflow; full PostgreSQL + web stack uses `docker-compose.yml`, `scripts/db-migrate.ps1`, `payguard-gateway`, and `web/`.
- **First-party file coverage:** All first-party source files across `crates/`, `gateway/`, `python/`, `db/migrations/`, `web/src/`, `scripts/`, `docs/`, and root manifests were inventoried and classified (`node_modules/`, `.git/`, `target/`, `dist/`, `.venv/`, caches excluded; real `.env` files excluded/none present in repo).
