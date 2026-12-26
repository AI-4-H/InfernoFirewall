DROP FUNCTION IF EXISTS fw_prune_session_log(integer);
DROP TABLE IF EXISTS session_checked;
GRANT SELECT, UPDATE, DELETE ON session_events TO fw_app;
DROP INDEX IF EXISTS session_events_age_idx;
DROP TABLE IF EXISTS session_log_settings;
