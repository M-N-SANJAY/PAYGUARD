-- 0006_vpeb_evidence.down.sql
DROP TRIGGER IF EXISTS trg_payment_evidence_events_immutable ON payment_evidence_events;
DROP TRIGGER IF EXISTS trg_payment_evidence_snapshots_immutable ON payment_evidence_snapshots;
DROP FUNCTION IF EXISTS prevent_vpeb_evidence_mutation();
DROP TABLE IF EXISTS payment_evidence_events;
DROP TABLE IF EXISTS payment_evidence_snapshots;
