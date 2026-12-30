# PAYGUARD — Phase 1, Phase 2 & Phase 2.1 Authorization Foundation and Gateway

**PAYGUARD** is a security and deterministic authorization layer for AI-initiated payments.

The AI agent is treated as **untrusted**. Every payment request submitted by an AI assistant must pass through PAYGUARD before reaching any payment executor.

What is implemented:
- **Rust Authorization Core (`crates/payguard-core`)**: Frozen Phase 1 deterministic rules engine enforcing Rules 1–10 using integer minor-unit arithmetic (paise for INR; floating-point arithmetic is forbidden), merchant/domain/payee verification, mission limits, idempotency, bound single-use approvals, velocity limits, permit lifecycle checks (`Issued -> SentToProvider -> AuthorizedAtProvider -> Captured`), and independent AP2 evidence re-validation.
- **Python AP2 Verification Adapter (`python/payguard_ap2`)**: Official AP2 SDK integration (`google-agentic-commerce/AP2`, pinned commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`, AP2 spec `v0.2`) handling SD-JWT/dSD-JWT chains, Direct & Autonomous mandates, merchant-signed `checkout_jwt` verification, mandate linkage, agent key binding, and receipts. Required **only** for AP2 transactions; non-AP2 transactions work without Python installed.
- **CLI & Persistent Rust Worker (`crates/payguard-cli`)**: Terminal interface (`payguard`) for inspecting Missions/Merchants, evaluating scenarios, running the 22-test security suite, and running the persistent NDJSON worker (`payguard worker`) with OS PID reporting and clean EOF exit.
- **Go Agent Registration & Interception Gateway (`gateway/`)**: Zero-dependency Go stdlib HTTP gateway exposing admin-only agent registration, Mission-bound `payments:create` capability grants/revocation, payment authorization routing, dispatch routed exclusively through the persistent Rust worker, loopback-by-default binding, bounded graceful shutdown, and OS-native worker cleanup (Windows Job Object / Linux `Pdeathsig` / Unix process groups).
- **Clean Release & Source Packaging (`packaging/`, `scripts/package_release.ps1`, `scripts/package_source.ps1`)**: Produces a self-contained `dist/PAYGUARD/` folder (`8.70 MB` extracted, incl. `config/trusted_merchants.json` public-key trust anchors), `dist/PAYGUARD-release-windows-amd64.zip` (`3.59 MB` compressed), and a clean source-only `dist/PAYGUARD-source.zip` (`0.25 MB` compressed) with zero `target/`, `dist/`, `.git/`, `.venv/`, debug symbols, or caches.

> **Important Scope Boundary**: PAYGUARD is a **prototype-only** local authorization foundation. It contains **no** PostgreSQL database, Redis, Kafka, frontend/PWA, Tazama/Jube, or real payment gateway/UPI/card integration. It does **not** universally intercept arbitrary external AI applications — it enforces control where payment tools are exposed exclusively through the PAYGUARD gateway. All state is in-memory and resets on process restart.

## Project Layout

```text
PAYGUARD/
├── Cargo.toml
├── Cargo.lock
├── pyproject.toml
├── uv.lock
├── README.md
├── .gitignore
├── crates/
│   ├── payguard-core/
│   │   ├── src/
│   │   └── tests/
│   └── payguard-cli/
│       ├── src/
│       │   ├── main.rs
│       │   └── worker.rs
│       └── tests/
│           ├── cli_tests.rs
│           └── worker_tests.rs
├── gateway/
│   ├── go.mod
│   ├── README.md
│   ├── cmd/payguard-gateway/main.go
│   └── internal/
│       ├── auth/store.go
│       ├── worker/client.go
│       └── server/
│           ├── server.go
│           └── server_test.go
├── python/
│   ├── payguard_ap2/
│   │   ├── __init__.py
│   │   ├── adapter.py
│   │   ├── cli.py
│   │   ├── contracts.py
│   │   ├── fixtures.py
│   │   └── verification.py
│   └── tests/
├── fixtures/
│   ├── missions/
│   ├── merchants/
│   ├── transactions/
│   └── ap2/
├── integration_tests/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── AP2_INTEGRATION.md
│   ├── SECURITY_INVARIANTS.md
│   └── TEST_REPORT.md
└── packaging/
    ├── config/.env.example
    ├── docs/
    ├── python/
    └── scripts/
└── scripts/
    ├── demo_gateway.ps1
    ├── package_release.ps1
    ├── package_source.ps1
    ├── run_all_checks.ps1
    └── test_packaged_release.ps1
```

## Quickstart (Windows PowerShell)

Ensure Rust (`~/.cargo/bin`), Python 3.11+, and `uv` are on `PATH`:

```powershell
# 1. Sync Python venv with pinned official AP2 SDK
uv sync --dev

# 2. Generate deterministic official-schema AP2 fixture bundles (already committed)
uv run payguard-ap2 generate-fixtures --output-dir fixtures/ap2

# 3. Build and inspect via CLI
cargo run -p payguard-cli -- --help
cargo run -p payguard-cli -- version
cargo run -p payguard-cli -- mission show MISSION_001
cargo run -p payguard-cli -- merchant list
cargo run -p payguard-cli -- evaluate --scenario price-drift
cargo run -p payguard-cli -- evaluate --scenario new-merchant
cargo run -p payguard-cli -- evaluate --scenario prompt-injection
cargo run -p payguard-cli -- evaluate --scenario ap2-tampering

# 4. Run the 22-test security suite
cargo run -p payguard-cli -- test
cargo run -p payguard-cli -- test --group merchant
cargo run -p payguard-cli -- test --group agent-security
cargo run -p payguard-cli -- test --group payment

# 5. Run the repeatable Phase 2 Go gateway demo
powershell -ExecutionPolicy Bypass -File scripts/demo_gateway.ps1

# 6. Run all checks (Rust, Go gateway, Python, E2E, and CLI security suite)
powershell -ExecutionPolicy Bypass -File scripts/run_all_checks.ps1

# 7. Build clean standalone release package (dist/PAYGUARD & ZIP)
powershell -ExecutionPolicy Bypass -File scripts/package_release.ps1

# 8. Build clean source-only archive (dist/PAYGUARD-source.zip)
powershell -ExecutionPolicy Bypass -File scripts/package_source.ps1

# 9. Verify the actual packaged runtime (non-AP2, AP2 valid/substituted/missing-anchor, graceful stop)
powershell -ExecutionPolicy Bypass -File scripts/test_packaged_release.ps1
```

## Consumer WebAuthn Initial Account Provisioning (Local Development)

Fresh PAYGUARD instances intentionally ship with **zero** pre-provisioned consumer accounts or passkeys. `PAYGUARD_ADMIN_TOKEN` is strictly reserved for administrative gateway operations and is never accepted as consumer authentication.

1. Start PostgreSQL (optional for in-memory dev) and the Go gateway (`payguard-gateway`), which defaults to `PAYGUARD_WEBAUTHN_RP_ID=localhost`, `PAYGUARD_WEBAUTHN_RP_ORIGINS=http://localhost:5173,http://127.0.0.1:5173`, and (in `development` mode when `PAYGUARD_CORS_ALLOWED_ORIGINS` is unset) the explicit CORS allowlist `http://localhost:5173`, `http://127.0.0.1:5173`, and `http://localhost:4173`. Set `PAYGUARD_CORS_ALLOWED_ORIGINS` to override (required explicitly in `production`; wildcards are rejected).
2. Start the frontend (`cd web && npm run dev`) and open **`http://localhost:5173/settings`** (or **`http://localhost:5173/auth?mode=setup`**).
   - **Origin note:** Always use `http://localhost:5173`, not `http://127.0.0.1:5173`, because WebAuthn rejects `rp.id="localhost"` on IP-literal origins.
3. Switch **Data source mode** to **Live gateway**. When zero passkeys exist (`GET /v1/auth/enrollment/status` reports `initialized: false`), Settings shows **Set up initial account**.
4. Enter a username and display name, then click **Create initial account & passkey**. The gateway verifies the WebAuthn attestation, stores only the public COSE credential and SHA-256 session token hash, and issues a short-lived cookie-less Bearer session (stored in `sessionStorage`, never `localStorage`).
5. **Post-bootstrap lock:** Once the first passkey is registered, unauthenticated calls to `POST /v1/auth/webauthn/register/begin` and `/finish` fail closed with `403 REGISTRATION_CLOSED` for both new and existing usernames. Revoking passkeys does not reopen public registration.
6. **Adding additional passkeys:** Sign in with an existing passkey, open **Settings → WebAuthn passkeys**, and click **Add passkey** (authenticated via your active consumer Bearer session and strictly bound to your own account).

## Size Distinctions (Measured on Windows amd64)

| Category | Size | Notes |
|---|---|---|
| Clean source-only archive (`dist/PAYGUARD-source.zip`) | `0.25 MB` (`257,428` B) | Extracted source: `0.77 MB` (`811,915` B); excludes `target/`, `dist/`, `.git/`, `.venv/`, caches |
| Rust debug cache (`target/debug`) | `557.89 MB` | Dev build artifacts; **never** shipped |
| Rust release cache (`target/release`) | `157.75 MB` | Intermediate build cache; **never** shipped |
| Dev Python venv (`.venv`) | `57.53 MB` | Development environment; **never** shipped |
| Stripped release Rust binary (`payguard.exe`) | `1.49 MB` (`1,564,160` B) | `opt-level = "s"`, thin LTO, stripped |
| Stripped release Go binary (`payguard-gateway.exe`) | `7.02 MB` (`7,361,024` B) | `-trimpath -ldflags="-s -w"`, stdlib only |
| Extracted release (`dist/PAYGUARD`) | `8.70 MB` (`9,119,573` B) | Runtime files + `config/trusted_merchants.json` + `manifest.json` |
| Release ZIP (`dist/PAYGUARD-release-windows-amd64.zip`) | `3.59 MB` (`3,767,408` B) | Compressed handoff archive |
| Runtime working-set memory (idle / post-tx) | `8.76 / 9.27 MB` (Go), `3.64 / 4.26 MB` (Rust) | Measured on packaged release without Python |
