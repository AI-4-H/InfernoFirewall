-- M16: usage and cost attribution.
--
-- Prices are USD per 1M tokens everywhere. A provider's own price is the
-- default for its models (for a self-hosted provider, the tenant's internal
-- rate); a catalog entry's or backend's price overrides it.
ALTER TABLE providers
    ADD COLUMN price_in numeric CHECK (price_in >= 0),
    ADD COLUMN price_out numeric CHECK (price_out >= 0),
    ADD COLUMN price_cached_in numeric CHECK (price_cached_in >= 0),
    -- Ask OpenAI-compatible servers for usage on streams the client did not
    -- ask it for (and remove it before the client sees it). Off for servers
    -- that reject `stream_options`.
    ADD COLUMN inject_usage boolean NOT NULL DEFAULT true;
ALTER TABLE model_catalog ADD COLUMN price_cached_in numeric CHECK (price_cached_in >= 0);
ALTER TABLE model_backends ADD COLUMN price_cached_in numeric CHECK (price_cached_in >= 0);

-- Tags an administrator puts on an API key (team, project, environment).
ALTER TABLE api_keys
    ADD COLUMN tags jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(tags) = 'object');

-- Per-tenant usage settings. `tag_policy` maps each tag a client may set with
-- X-FW-Tags to its allowed values (an empty array allows any value).
CREATE TABLE usage_settings (
    tenant_id      uuid    PRIMARY KEY REFERENCES tenants (id),
    tag_policy     jsonb   NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(tag_policy) = 'object'),
    ip_mode        text    NOT NULL DEFAULT 'full' CHECK (ip_mode IN ('full', 'truncate', 'none')),
    retention_days integer NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 3650),
    -- Raw rows are kept this long; the hourly rollup is kept longer.
    hourly_retention_months integer NOT NULL DEFAULT 13 CHECK (hourly_retention_months BETWEEN 1 AND 60),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE usage_settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON usage_settings
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE ON usage_settings TO fw_app;

-- One row per upstream attempt (chat) or tool call (MCP). A ledger, not the
-- hash chain: rows point to decision records, which stay the evidence.
CREATE SEQUENCE usage_events_id_seq;
CREATE TABLE usage_events (
    tenant_id          uuid        NOT NULL REFERENCES tenants (id),
    id                 bigint      NOT NULL DEFAULT nextval('usage_events_id_seq'),
    created_at         timestamptz NOT NULL DEFAULT now(),
    node_id            text        NOT NULL,
    path               text        NOT NULL CHECK (path IN ('chat', 'mcp')),
    principal_id       uuid        NOT NULL,
    principal_kind     text        NOT NULL,
    api_key_id         uuid,
    teams              text[]      NOT NULL DEFAULT '{}',
    session_id         text        NOT NULL,
    client_ip          inet,
    user_agent         text,
    -- chat: the public model name; mcp: the server.
    model              text,
    provider           text,
    upstream           text,
    trust              text,
    mcp_server         text,
    tool               text,
    -- chat: ok, status_NNN, timeout, breaker_open, error, untranslatable, cut;
    -- mcp: ok, error, denied, held.
    outcome            text        NOT NULL,
    answered           boolean     NOT NULL DEFAULT false,
    ttfb_ms            integer,
    duration_ms        integer,
    bytes_in           bigint,
    bytes_out          bigint,
    tokens_in          bigint      NOT NULL DEFAULT 0,
    tokens_out         bigint      NOT NULL DEFAULT 0,
    tokens_cached      bigint      NOT NULL DEFAULT 0,
    tokens_cache_write bigint      NOT NULL DEFAULT 0,
    tokens_reasoning   bigint      NOT NULL DEFAULT 0,
    usage_source       text        NOT NULL DEFAULT 'none'
                                   CHECK (usage_source IN ('reported', 'estimated', 'none')),
    -- USD; NULL when nothing was priced.
    cost               numeric,
    -- The prices used and where they came from, so history never moves.
    price              jsonb,
    key_tags           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    client_tags        jsonb       NOT NULL DEFAULT '{}'::jsonb,
    tags_dropped       integer     NOT NULL DEFAULT 0,
    tool_calls         integer     NOT NULL DEFAULT 0,
    tool_calls_blocked integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, created_at, id)
) PARTITION BY RANGE (created_at);
CREATE TABLE usage_events_default PARTITION OF usage_events DEFAULT;
CREATE INDEX usage_events_key_idx ON usage_events (tenant_id, api_key_id, created_at);
CREATE INDEX usage_events_model_idx ON usage_events (tenant_id, model, created_at);
ALTER TABLE usage_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON usage_events
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
-- Insert-only for the application; retention runs as the owner.
GRANT SELECT, INSERT ON usage_events TO fw_app;
GRANT USAGE ON SEQUENCE usage_events_id_seq TO fw_app;
CREATE INDEX usage_events_node_idx ON usage_events (tenant_id, node_id, id);

-- Hourly rollup per key, principal, model, provider and trust class, built by
-- the maintenance job one pass per raw row (watermarked per tenant). Dimensions
-- a row does not carry are the empty-string and nil-uuid sentinels. The metric
-- columns mirror the report's sums so long windows read the rollup without the
-- path filter; team, tag and address breakdowns read raw rows.
CREATE TABLE usage_hourly (
    tenant_id        uuid        NOT NULL REFERENCES tenants (id),
    hour             timestamptz NOT NULL,
    api_key_id       uuid        NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    principal_id     uuid        NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    model            text        NOT NULL DEFAULT '',
    provider         text        NOT NULL DEFAULT '',
    trust            text        NOT NULL DEFAULT '',
    requests         bigint      NOT NULL DEFAULT 0,
    attempts         bigint      NOT NULL DEFAULT 0,
    tool_calls       bigint      NOT NULL DEFAULT 0,
    tool_errors      bigint      NOT NULL DEFAULT 0,
    tool_denied      bigint      NOT NULL DEFAULT 0,
    tokens_in        bigint      NOT NULL DEFAULT 0,
    tokens_out       bigint      NOT NULL DEFAULT 0,
    tokens_cached    bigint      NOT NULL DEFAULT 0,
    cost             numeric,
    cost_estimated   numeric     NOT NULL DEFAULT 0,
    tokens_unpriced  bigint      NOT NULL DEFAULT 0,
    estimated_rows   bigint      NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, hour, api_key_id, principal_id, model, provider, trust)
);
ALTER TABLE usage_hourly ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON usage_hourly
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
-- The rollup runs inside a tenant transaction as the app role.
GRANT SELECT, INSERT, UPDATE ON usage_hourly TO fw_app;

-- How far the rollup has read each tenant's raw rows (usage_events ids).
CREATE TABLE usage_rollup_state (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    last_id   bigint NOT NULL DEFAULT 0
);
ALTER TABLE usage_rollup_state ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON usage_rollup_state
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE ON usage_rollup_state TO fw_app;

CREATE FUNCTION fw_create_usage_partition(day date) RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
    part text := 'usage_events_' || to_char(day, 'YYYYMMDD');
BEGIN
    IF to_regclass(part) IS NULL THEN
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF usage_events FOR VALUES FROM (%L) TO (%L)',
            part, day::timestamptz, (day + 1)::timestamptz);
    END IF;
    RETURN part;
END $$;

CREATE FUNCTION fw_ensure_usage_partitions(days_ahead integer DEFAULT 2) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    i integer;
BEGIN
    FOR i IN 0..days_ahead LOOP
        PERFORM fw_create_usage_partition(current_date + i);
    END LOOP;
    RETURN days_ahead + 1;
END $$;

-- Delete each tenant's raw rows older than its retention and its hourly rows
-- older than its hourly retention (default 90 days and 13 months). Whole
-- partitions older than the longest raw retention are dropped.
CREATE FUNCTION fw_prune_usage() RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
    n bigint;
    m bigint;
    longest integer;
    part record;
BEGIN
    DELETE FROM usage_events e
     WHERE e.created_at < now() - make_interval(days => COALESCE(
               (SELECT s.retention_days FROM usage_settings s WHERE s.tenant_id = e.tenant_id), 90));
    GET DIAGNOSTICS n = ROW_COUNT;
    DELETE FROM usage_hourly h
     WHERE h.hour < now() - make_interval(months => COALESCE(
               (SELECT s.hourly_retention_months FROM usage_settings s WHERE s.tenant_id = h.tenant_id), 13));
    GET DIAGNOSTICS m = ROW_COUNT;
    SELECT GREATEST(90, COALESCE(max(retention_days), 90)) INTO longest FROM usage_settings;
    FOR part IN
        SELECT c.relname
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
          JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relname = 'usage_events' AND c.relname ~ '^usage_events_[0-9]{8}$'
    LOOP
        IF to_date(substr(part.relname, 14), 'YYYYMMDD') < current_date - longest - 1 THEN
            EXECUTE format('DROP TABLE %I', part.relname);
        END IF;
    END LOOP;
    RETURN n;
END $$;

SELECT fw_ensure_usage_partitions(2);

-- Authentication also returns the key's tags, so they ride in the auth cache.
DROP FUNCTION fw_authenticate(bytea);
CREATE FUNCTION fw_authenticate(p_key_hash bytea)
RETURNS TABLE (key_id uuid, tenant_id uuid, principal_id uuid,
               kind text, display_name text, teams text[], key_tags jsonb)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH hit AS (
        UPDATE api_keys k
           SET last_used_at = now()
         WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
     RETURNING k.id, k.tenant_id, k.principal_id, k.tags
    )
    SELECT hit.id, hit.tenant_id, hit.principal_id, p.kind, p.display_name, p.teams, hit.tags
      FROM hit
      JOIN principals p ON p.tenant_id = hit.tenant_id AND p.id = hit.principal_id;
$$;
REVOKE ALL ON FUNCTION fw_authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_authenticate(bytea) TO fw_app;

-- Export work for both sources (M16). The usage branch reads the ledger
-- directly: every row is committed when it is written, so no checkpoint step
-- is needed, and `id` is the cursor position for a usage sink. Dropping is
-- required, not CREATE OR REPLACE: the return type gains a column.
DROP FUNCTION IF EXISTS fw_export_work();
CREATE FUNCTION fw_export_work() RETURNS TABLE (tenant_id uuid, sink_id uuid, node_id text, source text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT s.tenant_id, s.id, h.node_id, s.source
      FROM export_sinks s
      JOIN audit_heads h ON h.tenant_id = s.tenant_id
      LEFT JOIN export_sink_cursors c
             ON c.tenant_id = s.tenant_id AND c.sink_id = s.id AND c.node_id = h.node_id
     WHERE s.source = 'decisions' AND s.enabled AND h.seq > COALESCE(c.last_seq, 0)
    UNION
    SELECT s.tenant_id, s.id, u.node_id, s.source
      FROM export_sinks s
      JOIN (SELECT tenant_id, node_id, max(id) AS top
              FROM usage_events GROUP BY tenant_id, node_id) u ON u.tenant_id = s.tenant_id
      LEFT JOIN export_sink_cursors c
             ON c.tenant_id = s.tenant_id AND c.sink_id = s.id AND c.node_id = u.node_id
     WHERE s.source = 'usage' AND s.enabled AND u.top > COALESCE(c.last_seq, 0);
$$;
REVOKE ALL ON FUNCTION fw_export_work() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_export_work() TO fw_app;
