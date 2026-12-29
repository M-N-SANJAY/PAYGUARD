-- 0005_batch3_tazama_risk_and_arena.down.sql
-- Revert Batch 3 Tazama risk and Attack Arena schema additions.

DROP TABLE IF EXISTS attack_arena_runs;

ALTER TABLE payment_attempts
    DROP COLUMN IF EXISTS risk_evaluation_id,
    DROP COLUMN IF EXISTS risk_verdict;

DROP TABLE IF EXISTS risk_feedback_events;
DROP TABLE IF EXISTS risk_evaluations;
