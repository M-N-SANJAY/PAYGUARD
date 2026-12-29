-- 0002_identity_keys_sessions_nonces.up.sql
-- Core identity, cryptographic key metadata, WebAuthn/passkey credentials & challenges,
-- cookie-less bearer sessions (hashes only), agents, Ed25519 keys, atomic nonces, and capability grants.

CREATE TABLE cryptographic_keys (
    key_id VARCHAR(64) PRIMARY KEY,
    purpose VARCHAR(48) NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    algorithm VARCHAR(32) NOT NULL,
    public_fingerprint_sha256 BYTEA NOT NULL CHECK (octet_length(public_fingerprint_sha256) = 32),
    status VARCHAR(24) NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at TIMESTAMPTZ,
    rotated_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    UNIQUE (purpose, key_version)
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    username VARCHAR(128) NOT NULL UNIQUE,
    display_name VARCHAR(128) NOT NULL,
    webauthn_user_handle BYTEA NOT NULL UNIQUE CHECK (octet_length(webauthn_user_handle) BETWEEN 16 AND 64),
    encrypted_metadata BYTEA,
    metadata_nonce BYTEA CHECK (metadata_nonce IS NULL OR octet_length(metadata_nonce) = 12),
    metadata_key_id VARCHAR(64),
    metadata_key_version INTEGER CHECK (metadata_key_version IS NULL OR metadata_key_version >= 1),
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE webauthn_credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key_cose BYTEA NOT NULL,
    attestation_type VARCHAR(64) NOT NULL,
    aaguid BYTEA,
    sign_count BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    transports TEXT[] NOT NULL DEFAULT '{}',
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT
);

CREATE INDEX webauthn_credentials_user_status_idx ON webauthn_credentials(user_id, status);

CREATE TABLE webauthn_challenges (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    ceremony_type VARCHAR(24) NOT NULL CHECK (ceremony_type IN ('REGISTRATION', 'AUTHENTICATION')),
    challenge_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(challenge_hash) = 32),
    encrypted_session_data BYTEA NOT NULL,
    session_data_nonce BYTEA NOT NULL CHECK (octet_length(session_data_nonce) = 12),
    encryption_key_id VARCHAR(64) NOT NULL,
    encryption_key_version INTEGER NOT NULL CHECK (encryption_key_version >= 1),
    rp_id VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);

CREATE INDEX webauthn_challenges_expiry_idx ON webauthn_challenges(expires_at);

CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    auth_method VARCHAR(32) NOT NULL DEFAULT 'WEBAUTHN_PASSKEY',
    webauthn_credential_id UUID REFERENCES webauthn_credentials(id) ON DELETE RESTRICT,
    rotated_from_session_id UUID REFERENCES sessions(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_active_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    CHECK (expires_at > created_at)
);

CREATE INDEX sessions_user_id_idx ON sessions(user_id);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);

CREATE TABLE agents (
    agent_id VARCHAR(64) PRIMARY KEY,
    owner_user_id UUID REFERENCES users(id) ON DELETE RESTRICT,
    display_name VARCHAR(128) NOT NULL,
    requested_capabilities TEXT[] NOT NULL DEFAULT '{}',
    token_hash BYTEA UNIQUE CHECK (token_hash IS NULL OR octet_length(token_hash) = 32),
    require_ed25519 BOOLEAN NOT NULL DEFAULT TRUE,
    ap2_public_jwk JSONB,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT
);

CREATE TABLE agent_keys (
    key_id VARCHAR(64) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    algorithm VARCHAR(24) NOT NULL DEFAULT 'ED25519' CHECK (algorithm = 'ED25519'),
    public_key_bytes BYTEA NOT NULL CHECK (octet_length(public_key_bytes) = 32),
    public_key_fingerprint BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key_fingerprint) = 32),
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    rotated_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    UNIQUE (agent_id, key_version)
);

CREATE INDEX agent_keys_agent_status_idx ON agent_keys(agent_id, status);

CREATE TABLE agent_request_nonces (
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    key_id VARCHAR(64) NOT NULL REFERENCES agent_keys(key_id) ON DELETE RESTRICT,
    nonce VARCHAR(128) NOT NULL,
    http_method VARCHAR(16) NOT NULL,
    request_path TEXT NOT NULL,
    body_sha256 BYTEA NOT NULL CHECK (octet_length(body_sha256) = 32),
    request_timestamp TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);

CREATE INDEX agent_request_nonces_expiry_idx ON agent_request_nonces(expires_at);

CREATE TABLE capability_grants (
    grant_id VARCHAR(64) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    mission_id VARCHAR(64) NOT NULL,
    scope VARCHAR(64) NOT NULL,
    granted_by_user_id UUID REFERENCES users(id) ON DELETE RESTRICT,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT
);

CREATE INDEX capability_grants_lookup_idx ON capability_grants(agent_id, mission_id, scope);
