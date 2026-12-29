# PAYGUARD — Tazama v4.0.0 Risk Intelligence Stack

This directory deploys an isolated, minimal, pinned official **Tazama v4.0.0** transaction monitoring pipeline (`tazama-lf/tazama-stack@v4.0.0`).

## Pinned Official Components

| Service | Image | Purpose |
|---|---|---|
| `tazama-tms-service` | `tazamaorg/tms-service:4.0.0` | ISO 20022 REST ingestion (`POST /v1/evaluate/iso20022/pacs.008.001.10`, `pacs.002.001.12`, `GET /health`) |
| `tazama-event-director` | `tazamaorg/event-director:4.0.0` | Network-map router |
| `tazama-event-flow` | `tazamaorg/event-flow:4.0.0` | Entity/account block & override rule processor (`EFRuP@4.0.0`) |
| `tazama-rule-901` | `tazamaorg/rule-901:4.0.0` | Outgoing debtor velocity rule (`901@4.0.0`) |
| `tazama-rule-902` | `tazamaorg/rule-902:4.0.0` | Incoming creditor velocity rule (`902@4.0.0`) |
| `tazama-typology-processor` | `tazamaorg/typology-processor:4.0.0` | Typology scoring (`999-901-902@4.0.0`: alert >= 300, interdiction >= 500) |
| `tazama-event-adjudicator` | `tazamaorg/event-adjudicator:4.0.0` | Final alert aggregation (`NALT` / `ALRT` for every evaluation with `ALERTS_ONLY=false`) |
| `tazama-relay-ea` | `tazamaorg/relay-service-integration-nats:4.0.0` | Decodes internal protobuf `FRMSMessage` -> JSON `CMSRequest` on `payguard.tazama.adjudication` |
| `tazama-relay-tp` | `tazamaorg/relay-service-integration-nats:4.0.0` | Decodes interdiction protobuf -> JSON on `payguard.tazama.interdiction` |
| `tazama-nats` | `nats:2.10.24-alpine` | Internal message bus + loopback client port `127.0.0.1:4222` |
| `tazama-valkey` | `valkey/valkey:7.2.5` | Tazama-internal cache (never shared with PAYGUARD core) |
| `tazama-postgres` | `postgres:18` | Tazama-internal databases (`configuration`, `event_history`, `raw_history`, `evaluation`, `enrichment`) |

## Isolation & Ports

- Tazama's PostgreSQL (`tazama-postgres`) and Valkey (`tazama-valkey`) are **not exposed on host ports** and are completely separate from PAYGUARD's authoritative PostgreSQL (`127.0.0.1:5433`).
- Only `127.0.0.1:5000` (TMS HTTP), `127.0.0.1:4222` (NATS client), and `127.0.0.1:8222` (NATS monitoring) are bound to loopback.

## Wire Contract Notes (Verified Against `v4.0.0`)

- Inbound HTTP requests to `tms-service` **must not** contain `TenantId` (`"not": {"required": ["TenantId"]}` in `src/schemas/pacs.008.json` and `pacs.002.json`). With `AUTHENTICATED=false`, TMS injects `TenantId = "DEFAULT"`.
- `pacs.002.001.12` `ChrgsInf` is schema-defined as a 3-element array.
- `tazama-relay-ea` publishes JSON `CMSRequest` envelopes (`{message, report: {evaluationID, status, timestamp, tadpResult}, transaction, networkMap}`) to `payguard.tazama.adjudication`.
- `rule-901` and `rule-902` only count prior transactions when `TxSts === "ACCC"`. Pre-authorization risk checks send `TxSts: "ACCP"` (never falsely claiming settlement). Post-payment feedback maps:
  - `PROVIDER_AUTHORIZED` -> `ACSP`
  - `CAPTURED` / `SETTLED` -> `ACCC`
  - `DECLINED` / `FAILED` -> `RJCT`
  - `UNKNOWN` -> `PDNG`

## Lifecycle Commands

```powershell
# Start isolated Tazama v4.0.0 stack
powershell -ExecutionPolicy Bypass -File scripts/tazama-up.ps1

# Check health and container status
powershell -ExecutionPolicy Bypass -File scripts/tazama-status.ps1

# Stop Tazama stack (preserves data volume; pass -Volumes to wipe)
powershell -ExecutionPolicy Bypass -File scripts/tazama-down.ps1
```
