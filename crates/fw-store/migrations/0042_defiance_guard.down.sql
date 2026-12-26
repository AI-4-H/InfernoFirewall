DROP FUNCTION IF EXISTS fw_prune_instructions(integer);
DROP TABLE IF EXISTS model_profile_state;
DROP TABLE IF EXISTS model_profiles;
ALTER TABLE session_config DROP COLUMN IF EXISTS quarantine_after;
DROP TABLE IF EXISTS session_releases;
DROP INDEX IF EXISTS sessions_quarantined_idx;
ALTER TABLE sessions DROP COLUMN IF EXISTS quarantined_at, DROP COLUMN IF EXISTS quarantine_reason,
    DROP COLUMN IF EXISTS conversation,
    DROP COLUMN IF EXISTS offered_tools;
DROP TABLE IF EXISTS session_envelopes;
DROP FUNCTION IF EXISTS fw_envelope_rules(jsonb);
UPDATE sessions SET task_envelope = '{}'::jsonb WHERE task_envelope <> '{}'::jsonb;
