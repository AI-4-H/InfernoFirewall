-- A day partition cannot be detached while an enabled sink of any tenant has
-- records inside it that the sink has not acknowledged. Disabled sinks do not
-- hold retention; the override is the CLI's, and the CLI writes the record for
-- every tenant it overrides.

-- Which partitions past retention are held, naming the sink. Run by the CLI
-- before detaching; the guard function itself skips held partitions.
CREATE FUNCTION fw_export_guard_holdings(p_retention_days integer)
RETURNS TABLE (tenant_id uuid, tenant_name text, sink_name text, partition_name text, unacked bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    part record;
    part_day date;
    r record;
BEGIN
    FOR part IN
        SELECT c.relname
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname = 'decisions' AND c.relname ~ '^decisions_[0-9]{8}$'
    LOOP
        part_day := to_date(substr(part.relname, 11), 'YYYYMMDD');
        IF part_day < current_date - p_retention_days THEN
            FOR r IN EXECUTE format(
                'SELECT d.tenant_id, s.name AS sink, count(*) AS n
                   FROM %I d
                   JOIN export_sinks s
                     ON s.tenant_id = d.tenant_id AND s.enabled
                   JOIN export_sink_cursors c
                     ON c.tenant_id = s.tenant_id
                    AND c.sink_id = s.id
                    AND c.node_id = d.node_id
                  WHERE d.seq > c.last_seq
                  GROUP BY d.tenant_id, s.name',
                part.relname
            )
            LOOP
                IF r.n > 0 THEN
                    tenant_id := r.tenant_id;
                    tenant_name := (SELECT name FROM tenants WHERE id = r.tenant_id);
                    sink_name := r.sink;
                    partition_name := part.relname;
                    unacked := r.n;
                    RETURN NEXT;
                END IF;
            END LOOP;
        END IF;
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION fw_export_guard_holdings(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_export_guard_holdings(integer) TO fw_app;

-- The guarded detach: held partitions are skipped unless the caller has the
-- override. Returns the partitions it actually detached.
CREATE FUNCTION fw_detach_decisions_partitions_guarded(p_retention_days integer, p_override boolean)
RETURNS SETOF text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    part record;
    part_day date;
BEGIN
    FOR part IN
        SELECT c.relname
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname = 'decisions' AND c.relname ~ '^decisions_[0-9]{8}$'
    LOOP
        part_day := to_date(substr(part.relname, 11), 'YYYYMMDD');
        IF part_day < current_date - p_retention_days THEN
            IF p_override
               OR NOT EXISTS (
                   SELECT 1 FROM fw_export_guard_holdings(p_retention_days) h
                   WHERE h.partition_name = part.relname
               )
            THEN
                EXECUTE format('ALTER TABLE decisions DETACH PARTITION %I', part.relname);
                RETURN NEXT part.relname;
            END IF;
        END IF;
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION fw_detach_decisions_partitions_guarded(integer, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_detach_decisions_partitions_guarded(integer, boolean) TO fw_app;
