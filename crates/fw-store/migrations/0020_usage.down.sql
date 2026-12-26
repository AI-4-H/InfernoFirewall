DROP INDEX IF EXISTS usage_events_node_idx;

-- Restore the two functions this migration redefined to the shapes earlier
-- migrations defined them, so a rollback stopping between 0020 and 0017 leaves
-- the same state as a fresh install at 0017.
DROP FUNCTION IF EXISTS fw_export_work();
CREATE FUNCTION fw_export_work() RETURNS TABLE (tenant_id uuid, sink_id uuid, node_id text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT s.tenant_id, s.id, h.node_id
      FROM export_sinks s
      JOIN audit_heads h ON h.tenant_id = s.tenant_id
      LEFT JOIN export_sink_cursors c
             ON c.tenant_id = s.tenant_id AND c.sink_id = s.id AND c.node_id = h.node_id
     WHERE s.enabled AND h.seq > COALESCE(c.last_seq, 0);
$$;
REVOKE ALL ON FUNCTION fw_export_work() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_export_work() TO fw_app;

CREATE OR REPLACE FUNCTION fw_prune_usage() RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
    n bigint;
    longest integer;
    part record;
BEGIN
    DELETE FROM usage_events e
     WHERE e.created_at < now() - make_interval(days => COALESCE(
               (SELECT s.retention_days FROM usage_settings s WHERE s.tenant_id = e.tenant_id), 90));
    GET DIAGNOSTICS n = ROW_COUNT;
    SELECT GREATEST(90, COALESCE(max(retention_days), 90)) INTO longest FROM usage_settings;
    FOR part IN
        SELECT c.relname
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
          JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relname = 'usage_events' AND c.relname ~ '^usage_events_[0-9]{8}$'
         ORDER BY c.relname
    LOOP
        IF to_date(substr(part.relname, 14), 'YYYYMMDD')
           < current_date - longest THEN
            EXECUTE format('DROP TABLE %I', part.relname);
        END IF;
    END LOOP;
    RETURN n;
END $$;

DROP TABLE usage_hourly;
DROP TABLE usage_rollup_state;

DROP FUNCTION fw_prune_usage();
DROP FUNCTION fw_ensure_usage_partitions(integer);
DROP FUNCTION fw_create_usage_partition(date);
DROP TABLE usage_events;
DROP SEQUENCE usage_events_id_seq;
DROP TABLE usage_settings;
ALTER TABLE api_keys DROP COLUMN tags;
ALTER TABLE model_backends DROP COLUMN price_cached_in;
ALTER TABLE model_catalog DROP COLUMN price_cached_in;
ALTER TABLE providers
    DROP COLUMN inject_usage,
    DROP COLUMN price_cached_in,
    DROP COLUMN price_out,
    DROP COLUMN price_in;
DROP FUNCTION fw_authenticate(bytea);
CREATE FUNCTION fw_authenticate(p_key_hash bytea)
RETURNS TABLE (key_id uuid, tenant_id uuid, principal_id uuid,
               kind text, display_name text, teams text[])
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH hit AS (
        UPDATE api_keys k
           SET last_used_at = now()
         WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
     RETURNING k.id, k.tenant_id, k.principal_id
    )
    SELECT hit.id, hit.tenant_id, hit.principal_id, p.kind, p.display_name, p.teams
      FROM hit
      JOIN principals p ON p.tenant_id = hit.tenant_id AND p.id = hit.principal_id;
$$;
REVOKE ALL ON FUNCTION fw_authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_authenticate(bytea) TO fw_app;
