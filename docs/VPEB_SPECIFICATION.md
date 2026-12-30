# PAYGUARD Verifiable Payment Evidence Bundle (VPEB) Specification

**Schema identifier:** `payguard.vpeb.v1`
**JSON Schema:** [`docs/vpeb-schema-v1.json`](./vpeb-schema-v1.json)
**AP2 protocol covered:** AP2 spec `v0.2` (commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`), adapter contract `payguard.ap2.v1`
**Policy ruleset version:** `payguard.rules.v1`

---

## 1. Export Formats

| Scope | Content-Type | Filename pattern |
|---|---|---|
| Single transaction / permit | `application/json` | `PAYGUARD_EVIDENCE_<PERMIT_ID>.json` (or `<TX_ID>` if no permit issued) |
| Multiple transactions | `application/x-ndjson` | `PAYGUARD_EVIDENCE_<START>_<END>.ndjson` |

Every JSON document (and every NDJSON line) is one complete, independently verifiable `payguard.vpeb.v1` object.

## 2. RFC 8785 JSON Canonicalization Scheme (JCS)

VPEB integrity hashes use a dedicated **RFC 8785 (JCS)** canonicalizer (`crates/payguard-core/src/jcs.rs` and `gateway/internal/evidence/jcs.go`):

1. Object member names are sorted by **UTF-16 code unit order** (no Unicode NFC normalization, no locale collation).
2. Strings use minimal escaping per RFC 8785 §3.2.2.2 (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and lowercase `\u00xx` for control characters `U+0000`–`U+001F`). All other Unicode scalar values are emitted verbatim as UTF-8 without HTML escaping.
3. Numbers are exact signed (`i64`) or unsigned (`u64`) integers emitted in base-10. Floating-point numbers are forbidden in PAYGUARD security and evidence payloads and fail closed.
4. No insignificant whitespace.

> Note: Existing PAYGUARD HMAC payloads (`payguard.canonical.*`) remain unchanged in `crates/payguard-core/src/canonical.rs` and `gateway/internal/crypto/canonical.go`.

## 3. Hashing & Integrity Contract

### 3.1 Bundle payload digest
```
payload_digest_sha256 = lowercase_hex(SHA-256(RFC8785({
  "schema_version": bundle.schema_version,
  "bundle_id": bundle.bundle_id,
  "generated_at": bundle.generated_at,
  "evidence": bundle.evidence
})))
```
The `integrity` envelope is strictly excluded from its own hash input.

### 3.2 Original AP2 artifact digests
For each artifact in `evidence.ap2_evidence.artifacts`:
```
sha256_hex    = lowercase_hex(SHA-256(UTF-8(artifact.original_content)))
sha256_b64url = base64url_nopad(SHA-256(UTF-8(artifact.original_content)))
```
Original serialized SD-JWT/JWS tokens and disclosures are preserved verbatim and never reconstructed from decoded claims. Missing receipts or disclosures are never fabricated.

### 3.3 Lifecycle event hash chain
Events in `evidence.provider_lifecycle.events` are ordered by contiguous `sequence_number` starting at `1`:
- For `sequence_number == 1`: `prev_event_hash = "0000000000000000000000000000000000000000000000000000000000000000"` (64 zeros).
- For `sequence_number > 1`: `prev_event_hash = events[i-1].event_hash`.
- For every event:
```
event_hash = lowercase_hex(SHA-256(RFC8785(event_without_event_hash_field)))
```
`integrity.event_chain_head_hash` equals the last event's `event_hash` (or `null` when `events` is empty), and `integrity.event_chain_length` equals `len(events)`.

## 4. Signing Status & Future Attestation

- **SHA-256 is an integrity digest, not a digital signature.**
- Default deployments without a configured signing key emit `signing_status: "HASH_ONLY"` and `signature: null`. Portable verification reports the signature check as `NOT_PERFORMED` (never `PASS`).
- When an operator explicitly configures `PAYGUARD_EVIDENCE_SIGNING_KEY=<key_id>:<hex64_or_base64_32byte_seed>`, the gateway signs the raw 32-byte digest decoded from `payload_digest_sha256` using Ed25519 and emits `signing_status: "ED25519_SIGNED"` with `algorithm`, `key_id`, `public_key_hex`, `signature_hex`, and `signed_at`. Private keys are never exported.
- For **independently verifiable digital attestation** in production, PAYGUARD would additionally require: HSM/KMS-backed key custody, a published trust-anchor / PKI key registry, documented rotation/revocation policies, and external timestamping or transparency-log checkpoints.

## 5. Persistence Limitations

- Primary storage uses PostgreSQL append-only tables (`payment_evidence_snapshots`, `payment_evidence_events`) guarded by `BEFORE UPDATE OR DELETE` immutability triggers and least-privilege grants.
- An optional file-backed NDJSON journal (`PAYGUARD_EVIDENCE_JOURNAL_PATH`, e.g. `audit/payguard_evidence.ndjson`) provides crash-resilient fsynced append storage with startup integrity checks for corrupted or truncated records.
- **Important limitation:** An append-only local file is **not** immutable against an attacker with filesystem write access. A hash chain alone detects accidental corruption or partial edits, not a full-history rewrite by a host administrator. Mitigating full rewrite requires external signed checkpoints (WORM storage or an independently operated anchor service).

## 6. Lifecycle & Completeness Semantics

- **Completeness (`evidence.completeness.status`)** is independent of transaction outcome (`BLOCKED`, `FAILED`, `CAPTURED`):
  - `COMPLETE`: Authorization snapshot, policy evaluation, mission snapshot (when applicable), all required AP2 artifacts (including receipt when applicable), and verified lifecycle event chain are present.
  - `PARTIAL`: One or more expected records/artifacts are missing (e.g., legacy pre-migration attempt without snapshot, missing AP2 receipt, or unavailable verifier); every gap is enumerated in `missing_artifacts`.
  - `PENDING`: Transaction is still in-flight (e.g., `ASK_USER` / `HELD` / `SENT` / `PROVIDER_AUTHORIZED` / `CAPTURE_SENT` / `UNKNOWN`).
- **Settlement honesty:** PAYGUARD's payment provider interface implements `Authorize` and `Capture` only. `CAPTURED` is never reported as settled (`settlement_status: "CAPTURED_NOT_SETTLED"`).
- **Out of scope for `payguard.vpeb.v1`:** W3C Verifiable Credential issuance, ISO 20022 `pain.001` / `camt.053` generation, and RFC 9421 HTTP Message Signatures middleware.
