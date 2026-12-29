# PAYGUARD — Phase 1 & Phase 2 Authorization Foundation and Interception Gateway

**PAYGUARD** is a security and deterministic authorization layer for AI-initiated payments.

The AI agent is treated as **untrusted**. Every payment request submitted by an AI assistant must pass through PAYGUARD before reaching any payment executor.

What is implemented:
- **Rust Authorization Core (`crates/payguard-core`)**: Frozen Phase 1 deterministic rules engine enforcing Rules 1–10 using integer minor-unit arithmetic (paise for INR; floating-point arithmetic is forbidden), merchant/domain/payee verification, mission limits, idempotency, bound single-use approvals, velocity limits, permit lifecycle checks (`Issued -> SentToProvider -> AuthorizedAtProvider -> Captured`), and independent AP2 evidence re-validation.
- **Python AP2 Verification Adapter (`python/payguard_ap2`)**: Official AP2 SDK integration (`google-agentic-commerce/AP2`, pinned commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`, AP2 spec `v0.2`) handling SD-JWT/dSD-JWT chains, Direct & Autonomous mandates, merchant-signed `checkout_jwt` verification, mandate linkage, agent key binding, and receipts.
- **CLI & Persistent Rust Worker (`crates/payguard-cli`)**: Terminal interface (`payguard`) for inspecting Missions/Merchants, evaluating scenarios, running the 22-test security suite, and running the Phase 2 persistent NDJSON worker (`payguard worker`) that preserves engine state across requests.
- **Go Agent Registration & Interception Gateway (`gateway/`)**: Zero-dependency Go stdlib HTTP gateway exposing admin-only agent registration, Mission-bound `payments:create` capability grants/revocation, payment authorization routing, and dispatch routed exclusively through the persistent Rust worker.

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
└── scripts/
    ├── demo_gateway.ps1
    └── run_all_checks.ps1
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
```
