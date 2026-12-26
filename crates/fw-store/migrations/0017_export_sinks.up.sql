-- M15: per-tenant export sinks. Each sink ships one source — the tenant's
-- audit chain (every node's), or since M16 the usage ledger — to one
-- destination, filtered and formatted its own way. Delivery is
-- asynchronous: a cursor per (sink, node) moves only after the destination
-- acknowledges, and a lease lets any gateway node do the work without two
-- nodes sending the same range at once.
CREATE TABLE export_sinks (
    tenant_id         uuid        NOT NULL REFERENCES tenants (id),
    id                uuid        NOT NULL DEFAULT gen_random_uuid(),
    name              text        NOT NULL,
    kind              text        NOT NULL CHECK (kind IN
                          ('webhook', 'syslog', 'opensearch', 'kafka', 'splunk_hec', 's3', 'otlp', 'file')),
    -- Where and how to send; never a secret (those are sealed below).
    config            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- Which records: {"classes": [...], "verdicts": [...], "kinds": [...], "tools": [...]}; empty means all.
    filter            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    format            text        NOT NULL DEFAULT 'json' CHECK (format IN ('json', 'ocsf', 'cef')),
    -- M16: which stream the sink ships — the decision chain, or the usage
    -- ledger. The same cursors and leases carry both.
    source            text        NOT NULL DEFAULT 'decisions' CHECK (source IN ('decisions', 'usage')),
    enabled           boolean     NOT NULL DEFAULT true,
    -- Records written before this are not sent ('-infinity' sends all history).
    start_at          timestamptz NOT NULL DEFAULT '-infinity',
    credential_sealed bytea,
    credential_nonce  bytea,
    credential_key_id text,
    created_by        text        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name),
    CHECK ((credential_sealed IS NULL) = (credential_nonce IS NULL)
       AND (credential_sealed IS NULL) = (credential_key_id IS NULL))
);

CREATE TABLE export_sink_cursors (
    tenant_id       uuid        NOT NULL,
    sink_id         uuid        NOT NULL,
    node_id         text        NOT NULL,
    last_seq        bigint      NOT NULL DEFAULT 0,
    delivered       bigint      NOT NULL DEFAULT 0,
    lease_holder    text,
    lease_until     timestamptz,
    -- Back-off shared by every node: nobody retries before this.
    retry_at        timestamptz,
    failures        integer     NOT NULL DEFAULT 0,
    last_error      text,
    last_error_at   timestamptz,
    last_success_at timestamptz,
    PRIMARY KEY (tenant_id, sink_id, node_id),
    FOREIGN KEY (tenant_id, sink_id) REFERENCES export_sinks (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE export_sinks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON export_sinks
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
ALTER TABLE export_sink_cursors ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON export_sink_cursors
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON export_sinks, export_sink_cursors TO fw_app;

-- Export work spans tenants, but fw_app sees one tenant at a time. This narrow
-- function lists the (tenant, sink, node) pairs that have records to ship and
-- nothing else; the worker then reads each under that tenant's isolation.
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
