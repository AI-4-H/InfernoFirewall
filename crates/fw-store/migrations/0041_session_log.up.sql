-- What the session log (`session_events`) keeps of the text that passes
-- through, and for how long. Until now it kept everything, in full, forever.
-- A tenant without a row keeps redacted text for 30 days.
CREATE TABLE session_log_settings (
    tenant_id      uuid        PRIMARY KEY REFERENCES tenants (id),
    -- none: no text at all; redacted: what the detector recognises as secret or
    -- personal is replaced first; full: the text as it was.
    keep           text        NOT NULL DEFAULT 'redacted' CHECK (keep IN ('none', 'redacted', 'full')),
    retention_days integer     NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    changed_by     text        NOT NULL CHECK (changed_by <> ''),
    changed_at     timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE session_log_settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON session_log_settings
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT ON session_log_settings TO fw_app;

CREATE INDEX session_events_age_idx ON session_events (tenant_id, created_at);
-- The gateway writes the log. It does not read it back or change it.
REVOKE SELECT, UPDATE, DELETE ON session_events FROM fw_app;

-- Which messages of a conversation the firewall has already checked, so that a
-- client resending its history does not have them checked again, and one that
-- sends history nobody checked does. The mark is a hash; it holds no text.
CREATE TABLE session_checked (
    tenant_id  uuid        NOT NULL,
    session_id text        NOT NULL,
    mark       bytea       NOT NULL CHECK (octet_length(mark) = 16),
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, session_id, mark),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);
CREATE INDEX session_checked_age_idx ON session_checked (checked_at);
ALTER TABLE session_checked ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON session_checked
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT ON session_checked TO fw_app;

-- Delete up to `batch` log entries past their tenant's retention, and up to as
-- many marks older than 30 days (a message whose mark is gone is checked again).
-- Returns how many log entries went; call it until that is less than `batch`.
-- The gateway runs this hourly; like the other cross-tenant jobs it is a narrow
-- function owned by the migration role.
CREATE FUNCTION fw_prune_session_log(batch integer) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH marks AS (
        DELETE FROM session_checked WHERE ctid = ANY (ARRAY(
            SELECT ctid FROM session_checked
             WHERE checked_at < now() - interval '30 days' LIMIT batch))
    ), gone AS (
        DELETE FROM session_events WHERE ctid = ANY (ARRAY(
            SELECT e.ctid
              FROM tenants t
              LEFT JOIN session_log_settings s ON s.tenant_id = t.id
              JOIN session_events e ON e.tenant_id = t.id
               AND e.created_at < now() - make_interval(days => COALESCE(s.retention_days, 30))
             LIMIT batch))
        RETURNING 1
    )
    SELECT count(*) FROM gone
$$;
REVOKE ALL ON FUNCTION fw_prune_session_log(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_prune_session_log(integer) TO fw_app;
