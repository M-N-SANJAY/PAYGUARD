-- 0002_identity_keys_sessions_nonces.down.sql

DROP TABLE IF EXISTS capability_grants;
DROP TABLE IF EXISTS agent_request_nonces;
DROP TABLE IF EXISTS agent_keys;
DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS webauthn_challenges;
DROP TABLE IF EXISTS webauthn_credentials;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS cryptographic_keys;
