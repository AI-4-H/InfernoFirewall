DROP FUNCTION fw_set_health(uuid, uuid, text);
DROP FUNCTION fw_probe_targets();
ALTER TABLE model_backends DROP COLUMN probe_path, DROP COLUMN health, DROP COLUMN health_checked_at;
ALTER TABLE model_catalog DROP COLUMN probe_path, DROP COLUMN health, DROP COLUMN health_checked_at;
