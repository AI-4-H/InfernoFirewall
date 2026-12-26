-- The range a delivery is in flight for, stored on the cursor when a batch is
-- first assembled: a retry resends exactly the same range, so object storage
-- overwrites the same object instead of writing a second, longer one.
-- `checkpoint_seq` records the last checkpoint shipped on each chain, so
-- checkpoints reach sinks that accept `system` records.
ALTER TABLE export_sink_cursors
    ADD COLUMN in_flight_first bigint,
    ADD COLUMN in_flight_last bigint,
    ADD COLUMN checkpoint_seq bigint NOT NULL DEFAULT 0;

-- The sweep names the rows it expires so the caller can write each tenant's
-- record for the change; it does the change itself, so the record and the
-- expiry describe the same rows.
CREATE FUNCTION fw_expired_approvals() RETURNS TABLE (tenant_id uuid, id uuid, session_id text, tool_name text)
LANGUAGE sql SECURITY DEFINER SET search_path = public AS
$$ UPDATE approvals SET state = 'expired'
   WHERE state IN ('pending', 'approved') AND expires_at <= now()
   RETURNING tenant_id, id, session_id, tool_name $$;
REVOKE ALL ON FUNCTION fw_expired_approvals() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_expired_approvals() TO fw_app;
