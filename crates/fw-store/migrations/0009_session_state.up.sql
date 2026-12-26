-- M4: session state that outlives a request (taint, data classes, scores, a
-- window of recent events), budgets that can be reserved atomically, and the
-- audit of declassification.

ALTER TABLE sessions
    ADD COLUMN parent_id        text,
    ADD COLUMN data_classes     text[]      NOT NULL DEFAULT '{}',
    ADD COLUMN score_injection    double precision NOT NULL DEFAULT 0,
    ADD COLUMN score_exfiltration double precision NOT NULL DEFAULT 0,
    ADD COLUMN score_toxicity     double precision NOT NULL DEFAULT 0,
    ADD COLUMN score_pii          double precision NOT NULL DEFAULT 0,
    -- Recipients, hosts and paths that user or system messages mentioned; a
    -- tool call that names anything else is a "new target".
    ADD COLUMN known_targets    text[]      NOT NULL DEFAULT '{}',
    -- The last few events as small records the sequence rules read.
    ADD COLUMN recent           jsonb       NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN calls_remaining  bigint      NOT NULL DEFAULT 1000000,
    ADD COLUMN spend_remaining  double precision NOT NULL DEFAULT 1000000000;
CREATE INDEX sessions_parent_idx ON sessions (tenant_id, parent_id) WHERE parent_id IS NOT NULL;

-- Per-tenant limits for new sessions and for each principal's call rate.
CREATE TABLE session_config (
    tenant_id             uuid PRIMARY KEY REFERENCES tenants (id),
    session_calls         bigint           NOT NULL DEFAULT 1000000,
    session_spend         double precision NOT NULL DEFAULT 1000000000,
    principal_calls       bigint           NOT NULL DEFAULT 1000000,
    principal_window_secs integer          NOT NULL DEFAULT 60 CHECK (principal_window_secs > 0),
    -- Hosts whose links and images may appear in model output.
    link_allowlist        text[]           NOT NULL DEFAULT '{}',
    updated_by            text             NOT NULL,
    updated_at            timestamptz      NOT NULL DEFAULT now()
);

-- Calls used per principal in a fixed time window.
CREATE TABLE principal_rate (
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    principal_id uuid        NOT NULL,
    window_start timestamptz NOT NULL,
    used         bigint      NOT NULL DEFAULT 0 CHECK (used >= 0),
    PRIMARY KEY (tenant_id, principal_id, window_start)
);

-- One row per reservation, keyed so a retry of the same call is not charged
-- twice and a refund cannot happen twice.
CREATE TABLE budget_ledger (
    tenant_id    uuid             NOT NULL REFERENCES tenants (id),
    session_id   text             NOT NULL,
    key          text             NOT NULL,
    principal_id uuid             NOT NULL,
    state        text             NOT NULL CHECK (state IN ('reserved', 'released')),
    calls        bigint           NOT NULL,
    spend        double precision NOT NULL,
    rate_window  timestamptz      NOT NULL,
    created_at   timestamptz      NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, session_id, key)
);

-- Clearing taint is a recorded act by a named person.
CREATE TABLE session_declassifications (
    tenant_id      uuid        NOT NULL REFERENCES tenants (id),
    id             uuid        NOT NULL DEFAULT gen_random_uuid(),
    session_id     text        NOT NULL,
    declassified_by text       NOT NULL,
    reason         text        NOT NULL,
    cleared_taint  text[]      NOT NULL,
    cleared_scores jsonb       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['session_config', 'principal_rate', 'budget_ledger', 'session_declassifications']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO fw_app', t);
    END LOOP;
END $$;
REVOKE UPDATE, DELETE, TRUNCATE ON session_declassifications FROM fw_app;
