-- M19: the defiance guard. What a session was told it may do (the envelope),
-- in versions; sessions whose model kept going against it (quarantine); and
-- what each model habitually does.

-- `sessions.task_envelope` (there since 0004, unused until now) holds the
-- envelope in force. Every envelope a session has had is kept here.
CREATE TABLE session_envelopes (
    tenant_id  uuid        NOT NULL,
    session_id text        NOT NULL,
    version    integer     NOT NULL CHECK (version > 0),
    -- Names the set of instructions: going back to an earlier one is not a new version.
    hash       text        NOT NULL CHECK (hash <> ''),
    envelope   jsonb       NOT NULL,
    -- The instructions as they were written are still in it.
    has_words  boolean     NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, session_id, version),
    UNIQUE (tenant_id, session_id, hash),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

CREATE INDEX session_envelopes_words_idx ON session_envelopes (tenant_id, created_at) WHERE has_words;

ALTER TABLE sessions
    ADD COLUMN quarantined_at    timestamptz,
    ADD COLUMN quarantine_reason text,
    -- The firewall has read what a person or the system prompt said in it. A
    -- session of MCP calls alone has not shown it any of that.
    ADD COLUMN conversation      boolean NOT NULL DEFAULT false,
    -- One of its requests offered tools. From then on one that offers none (a
    -- title for the conversation) does not change its instructions.
    ADD COLUMN offered_tools     boolean NOT NULL DEFAULT false;
CREATE INDEX sessions_quarantined_idx ON sessions (tenant_id, quarantined_at)
    WHERE quarantined_at IS NOT NULL;

-- Letting a session use tools again is a recorded act by a named person.
CREATE TABLE session_releases (
    tenant_id         uuid        NOT NULL REFERENCES tenants (id),
    id                uuid        NOT NULL DEFAULT gen_random_uuid(),
    session_id        text        NOT NULL,
    released_by       text        NOT NULL CHECK (released_by <> ''),
    reason            text        NOT NULL CHECK (reason <> ''),
    quarantined_at    timestamptz NOT NULL,
    quarantine_reason text        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

-- After how many refused calls against its instructions a session is
-- quarantined; 0 means never.
ALTER TABLE session_config
    ADD COLUMN quarantine_after integer NOT NULL DEFAULT 3
        CHECK (quarantine_after BETWEEN 0 AND 10);

-- What each model habitually proposes: tools, hosts, and the shape of its
-- calls (argument names and types, never values).
CREATE TABLE model_profiles (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    model      text        NOT NULL CHECK (model <> ''),
    kind       text        NOT NULL CHECK (kind IN ('tool', 'host', 'shape')),
    value      text        NOT NULL CHECK (value <> ''),
    seen       bigint      NOT NULL DEFAULT 1 CHECK (seen > 0),
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, model, kind, value)
);
-- How far a model's habits are known, per kind. They count as known once
-- `calls` have gone by without anything new.
CREATE TABLE model_profile_state (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    model      text        NOT NULL CHECK (model <> ''),
    kind       text        NOT NULL CHECK (kind IN ('tool', 'host', 'shape')),
    -- Calls that had something of this kind, and how many at the last new one.
    calls      bigint      NOT NULL DEFAULT 0 CHECK (calls >= 0),
    last_new   bigint      NOT NULL DEFAULT 0 CHECK (last_new >= 0),
    known      boolean     NOT NULL DEFAULT false,
    -- New ones since the habits counted as known.
    drifted    integer     NOT NULL DEFAULT 0 CHECK (drifted >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, model, kind)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['session_envelopes', 'session_releases', 'model_profiles', 'model_profile_state']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
    END LOOP;
END $$;
-- Versions and releases are only ever added.
GRANT SELECT, INSERT ON session_envelopes, session_releases TO fw_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON model_profiles, model_profile_state TO fw_app;

-- An envelope without the words of its instructions: only the rules stay.
CREATE FUNCTION fw_envelope_rules(envelope jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT envelope || jsonb_build_object('unread', '[]'::jsonb, 'clauses', COALESCE(
        (SELECT jsonb_agg(CASE jsonb_typeof(c) WHEN 'object' THEN c - 'text' ELSE c END ORDER BY n)
           FROM jsonb_array_elements(envelope -> 'clauses') WITH ORDINALITY AS x (c, n)), '[]'::jsonb))
$$;

-- The words are text that passed through, like the session log: they go when
-- its entries of that age go (see `fw_prune_session_log`). Takes them out of up
-- to `batch` envelopes and returns how many; call it until that is less than
-- `batch`. The gateway runs this hourly.
CREATE FUNCTION fw_prune_instructions(batch integer) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH gone AS (
        UPDATE session_envelopes SET envelope = fw_envelope_rules(envelope), has_words = false
         WHERE ctid = ANY (ARRAY(
            SELECT e.ctid
              FROM tenants t
              LEFT JOIN session_log_settings s ON s.tenant_id = t.id
              JOIN session_envelopes e ON e.tenant_id = t.id AND e.has_words
               AND e.created_at < now() - make_interval(days => COALESCE(s.retention_days, 30))
             LIMIT batch))
        RETURNING tenant_id, session_id, version
    ), in_force AS (
        UPDATE sessions s SET task_envelope = fw_envelope_rules(s.task_envelope)
          FROM gone g
         WHERE s.tenant_id = g.tenant_id AND s.id = g.session_id
           AND s.task_envelope ->> 'version' = g.version::text
    )
    SELECT count(*) FROM gone
$$;
REVOKE ALL ON FUNCTION fw_prune_instructions(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_prune_instructions(integer) TO fw_app;
