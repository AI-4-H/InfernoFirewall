DROP FUNCTION fw_active_hashes();
DROP FUNCTION fw_approval_queue_age();
DROP FUNCTION fw_audit_tenants(text);
ALTER TABLE export_cursors DROP CONSTRAINT export_cursors_pkey;
ALTER TABLE export_cursors DROP COLUMN node_id;
ALTER TABLE export_cursors ADD PRIMARY KEY (tenant_id, sink);
ALTER TABLE checkpoints DROP COLUMN public_key;
DROP TRIGGER audit_heads_guard ON audit_heads;
DROP FUNCTION audit_heads_guard();
DROP TABLE audit_heads;
DROP INDEX decisions_approval_idx;
ALTER TABLE decisions
    DROP COLUMN principal_id, DROP COLUMN reason_code, DROP COLUMN reason,
    DROP COLUMN approval_id, DROP COLUMN stage_latency, DROP COLUMN preprocessing;
DROP FUNCTION fw_to_micros(timestamptz);
DROP FUNCTION fw_from_micros(bigint);
