# PAYGUARD Phase 2 — Agent Registration & Payment Interception Gateway

> **Status**: Prototype-only local integration (in-memory state, simulated payment provider, no real payment rails or production security certification).

`gateway/` is a Go standard-library HTTP API gateway (zero external dependencies) that sits in front of a single **persistent** Rust authorization worker (`payguard worker`):

```text
AI Agent (untrusted)
    │  Authorization: Bearer pg_agent_...
    ▼
Go API Gateway (gateway/)
    │  - Constant-time auth (SHA-256 hashes only)
    │  - Admin-only registration / capability grant / revoke
    │  - Strict JSON schema (blocks time & permit injection)
    │  - Mission-bound `payments:create` capability gate
    │  NDJSON stdin/stdout (contract: payguard.worker.v1)
    ▼
Persistent Rust Authorization Worker (`payguard worker`)
    │  - Single live `AuthorizationEngine` instance
    │  - Independent Rust HMAC agent authentication
    │  - Budgets, idempotency, velocity, AP2 single-use state
    │  - Fresh `trusted_system_unix_ts()` per call
    ├──► Python AP2 Verification Adapter (`payguard_ap2`)
    └──► Simulated Payment Provider (test-only; never called by Go)
```

## Endpoints

| Method & Path | Authority | Purpose |
|---|---|---|
| `GET /healthz` | Public | Returns gateway status and persistent Rust worker health (`worker_instance_id`, `requests_processed`, `provider_calls_received`). Returns `503` if worker is unavailable. |
| `POST /v1/agents/register` | Admin Bearer | Registers an agent, generates a random credential (`pg_agent_...`) once, stores only its SHA-256 hash in Go and HMAC tag in Rust. No capabilities are granted at registration. |
| `POST /v1/agents/{agent_id}/capabilities/grant` | Admin Bearer | Grants `payments:create` bound to `(agent_id, mission_id)` with optional `expires_in_seconds`. |
| `POST /v1/agents/{agent_id}/capabilities/revoke` | Admin Bearer | Revokes a Mission-bound `payments:create` grant. Immediately blocks future authorizations and dispatches. |
| `POST /v1/payments/authorize` | Agent Bearer | Authenticates agent, verifies active Mission-bound `payments:create` capability, rejects time/permit injection (`400`), forwards to Rust worker, returns Rust decision + redacted permit summary (`hmac_tag_hex` omitted) + `settlement_status: "NOT_SETTLED"`. |
| `POST /v1/payments/{tx_id}/dispatch` | Agent Bearer | Accepts empty body or `{}` only, verifies ownership and active capability, invokes Rust's lifecycle guard and simulated provider. Never calls any provider from Go. |

## Agent & Capability Model

- **Agent Registration**: Administrative action binding an `agent_id` to a generated bearer credential. Agents cannot self-register.
- **Capability Grant**: Separate administrative action granting `payments:create` bound to a specific `(agent_id, mission_id)`. Payment requests and AP2 artifacts never create or expand capabilities.
- **Independent Rust Authentication**: Go resolves the agent ID from the bearer token and forwards the credential to the persistent Rust worker, which independently verifies it via HMAC inside `AgentRegistry`. Go never sends `authenticated=true`.
- **No Raw Credential Storage or Logging**: Raw admin and agent tokens are hashed (`SHA-256` in Go, HMAC-SHA256 in Rust) and never logged.

## Persistent Rust Worker Protocol (`payguard.worker.v1`)

Transport: newline-delimited JSON over `stdin`/`stdout` (`payguard worker --provider-mode approve|decline|timeout --workspace-root <path>`).

Supported operations: `health`, `register_agent`, `authorize`, `dispatch`, `inspect_mission`.
- `stdout` contains strictly one compact JSON response per line.
- `stderr` carries diagnostics only (never raw credentials).
- Malformed JSON, unknown ops, extra fields, and unsupported `contract_version` return `ok: false` without crashing the worker.
- If the worker crashes, times out, or closes unexpectedly, the Go gateway **fails closed** (`503 WORKER_UNAVAILABLE`) and never silently restarts the worker (which would erase in-memory budget, idempotency, and AP2 replay state).

## Configuration Variables

- `PAYGUARD_ADMIN_TOKEN` — required non-empty admin bearer token (never logged; `start-payguard.ps1` generates an ephemeral token if unset).
- `PAYGUARD_LISTEN_ADDR` — HTTP bind address, defaults strictly to `127.0.0.1:8080`. External binds warn and are refused unless `PAYGUARD_ALLOW_EXTERNAL_BIND=true`. (Legacy `PAYGUARD_GATEWAY_ADDR` is also accepted as a fallback.)
- `PAYGUARD_WORKER_BIN` — optional path to `payguard.exe`; auto-discovers a sibling binary next to `payguard-gateway.exe` first.
- `PAYGUARD_TRUSTED_MERCHANTS_FILE` — optional path to `trusted_merchants.json` (defaults to `<workspace_root>/config/trusted_merchants.json`, then `packaging/config/trusted_merchants.json`). Contains only public EC P-256 JWKs; private key field `"d"` is rejected at startup.
- `PAYGUARD_PYTHON_BIN` — optional path to Python executable for AP2 verification. Non-AP2 transactions work without Python; AP2 requests fail closed if unavailable.
- `PAYGUARD_PROVIDER_MODE` — `approve` (default), `decline`, or `timeout`.
- `PAYGUARD_SHUTDOWN_TIMEOUT` — bounded graceful shutdown timeout (default `5s`).

## Process Lifecycle Hardening (Phase 2.1)

- **Normal shutdown (foreground & background)**: Foreground `Ctrl+C` (`SIGINT`/`SIGTERM`) and background `scripts/stop-payguard.ps1` (which signals the local logon-session-scoped Win32 event `Local\PAYGUARD_SHUTDOWN_<PID>`) both trigger the exact same graceful path: HTTP server drains active requests within `PAYGUARD_SHUTDOWN_TIMEOUT` (forcing close on deadline), then closes the Rust worker's `stdin`, waits up to `shutdownTimeout`, and escalates to OS process-tree termination if needed. `stop-payguard.ps1` falls back to `Stop-Process -Force` only if graceful shutdown times out or the event cannot be opened.
- **Unexpected Go termination**:
  - **Windows** (`proc_windows.go`): pre-creates a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) before `cmd.Start()` and assigns the Rust worker immediately after `cmd.Start()`. Even a `TerminateProcess` / force-kill / crash terminates the worker automatically. *Narrow startup limitation*: Go's `os/exec` does not expose `CREATE_SUSPENDED` / `hThread`, leaving a sub-millisecond window between `CreateProcessW` and `AssignProcessToJobObject`.
  - **Linux** (`proc_linux.go`): `Setpgid: true` + `Pdeathsig: SIGKILL` (cross-compiled only; untested on native Linux kernel).
  - **Other Unix / macOS** (`proc_unix.go`): `Setpgid: true` process-group termination on shutdown + stdin EOF exit (no kernel `Pdeathsig`; cross-compiled only; untested on native macOS).
- **Worker crash**: fails closed with `503 WORKER_UNAVAILABLE` and never silently restarts (avoiding reset of in-memory budget, idempotency, and AP2 replay state).

## Startup, Demo, Packaging & Shutdown

### Automated Demo (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo_gateway.ps1
```

### Build Clean Release Package (`dist/PAYGUARD` & ZIP)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package_release.ps1
```

Produces `dist/PAYGUARD/` (8.70 MB extracted: `payguard.exe` 1.49 MB + `payguard-gateway.exe` 7.02 MB + `config/trusted_merchants.json` + runtime config/scripts/docs/optional Python AP2 adapter + `manifest.json`) and `dist/PAYGUARD-release-windows-amd64.zip` (3.59 MB). Debug symbols, `target/`, `.venv/`, `.git/`, caches, and tests are strictly excluded.

### Build Clean Source-Only Archive (`dist/PAYGUARD-source.zip`)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package_source.ps1
```

### Manual Startup & Shutdown

```powershell
# 1. Build the Rust worker binary and Go gateway binary
cargo build -p payguard-cli
cd gateway
go build -o ..\target\debug\payguard-gateway.exe .\cmd\payguard-gateway
cd ..

# 2. Set a non-empty admin token and start the gateway
$env:PAYGUARD_ADMIN_TOKEN = "replace-with-random-local-admin-token"
.\target\debug\payguard-gateway.exe --listen 127.0.0.1:8080 --provider-mode approve

# 3. Stop cleanly with Ctrl+C (gracefully drains HTTP server and closes the Rust worker)
```

## Limitations & Scope Boundary

- **Not universal interception**: This gateway does **not** intercept arbitrary external AI applications or network traffic. It demonstrates PAYGUARD's boundary when payment tools are exposed to an AI agent exclusively through the PAYGUARD-controlled gateway.
- **In-memory state only**: Registered agents, capability grants, Mission ledgers, idempotency records, permits (`SentToProvider`, etc.), and consumed AP2 mandates all reset on process restart.
- **Future work**: Durable atomic persistence in PostgreSQL, distributed authenticated IPC, real approval workflows, and production payment provider integration remain outside Phase 2 scope.
