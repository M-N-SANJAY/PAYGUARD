# PAYGUARD Phase 2.1 Release — Quickstart

This standalone release directory contains only runtime necessities:
- `payguard-gateway.exe` — Go HTTP API gateway (stdlib only, stripped symbols)
- `payguard.exe` — Rust authorization worker & CLI (release optimized, stripped)
- `config/.env.example` — placeholder environment configuration
- `config/trusted_merchants.json` — minimal **synthetic prototype** trusted merchant public EC P-256 JWKs (public keys only; SHA-256 recorded in `manifest.json`)
- `python/` — optional AP2 verification adapter sources, pinned `uv.lock`, and setup script
- `scripts/start-payguard.ps1` & `scripts/stop-payguard.ps1`
- `manifest.json` — build metadata, binary SHA-256 hashes, pinned AP2 commit

## 1. Quick Start (Non-AP2 Mode — No Python Required)

```powershell
# Start in the foreground on http://127.0.0.1:8080 (generates ephemeral admin token)
powershell -ExecutionPolicy Bypass -File .\scripts\start-payguard.ps1

# Or start in the background with your own admin token
$env:PAYGUARD_ADMIN_TOKEN = "replace-with-your-random-local-token"
powershell -ExecutionPolicy Bypass -File .\scripts\start-payguard.ps1 -Background

# Check health (shows gateway + persistent Rust worker PID & instance ID)
Invoke-RestMethod http://127.0.0.1:8080/healthz

# Stop gracefully via local logon-session event (drains HTTP, closes Rust worker stdin; escalates to force-kill only on timeout)
powershell -ExecutionPolicy Bypass -File .\scripts\stop-payguard.ps1
```

## 2. Optional AP2 Verification Setup (Python 3.11+ & uv)

Ordinary non-AP2 transactions work without Python. To enable official AP2 mandate verification:

```powershell
powershell -ExecutionPolicy Bypass -File .\python\setup-python.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\start-payguard.ps1 -RequireAp2
```

If an AP2 bundle is sent without Python configured, PAYGUARD **fails closed** (`BLOCK`, `AP2_VERIFICATION_FAILED`).

## 3. Configuration Variables

Copy `config/.env.example` to `config/.env` if you want persistent local config (never commit real secrets):

- `PAYGUARD_ADMIN_TOKEN` — required admin bearer token (generated ephemerally by `start-payguard.ps1` if omitted)
- `PAYGUARD_LISTEN_ADDR` — default `127.0.0.1:8080` (non-loopback binds are refused unless `PAYGUARD_ALLOW_EXTERNAL_BIND=true`)
- `PAYGUARD_WORKER_BIN` — defaults to `./payguard.exe` next to the gateway binary
- `PAYGUARD_PYTHON_BIN` — optional path to the Python AP2 venv executable
- `PAYGUARD_PROVIDER_MODE` — `approve` (default), `decline`, or `timeout` (simulated provider only)
