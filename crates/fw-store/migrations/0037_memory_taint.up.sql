-- M4: taint through agent memory. A tool can declare the memory store it
-- reads or writes, and where its result comes from (the `untrusted:<source>`
-- label). Both are optional; a tool without them behaves as before.
ALTER TABLE tools
    ADD COLUMN memory jsonb CHECK (memory IS NULL OR jsonb_typeof(memory) = 'object'),
    ADD COLUMN source text CHECK (source IS NULL OR source IN ('web', 'file', 'memory', 'child_agent', 'tool'));

-- What has been written to each memory store: the union of the taint and data
-- classes, and the highest scores, of every session that wrote to it. Facts
-- only grow, as in `sessions`; only a declassification clears them. `owner`
-- is the principal's id for a per-principal store and '*' for a tenant-wide
-- one.
CREATE TABLE memory_labels (
    tenant_id          uuid        NOT NULL REFERENCES tenants (id),
    store              text        NOT NULL CHECK (store ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    owner              text        NOT NULL CHECK (owner <> ''),
    taint              text[]      NOT NULL DEFAULT '{}',
    data_classes       text[]      NOT NULL DEFAULT '{}',
    score_injection    double precision NOT NULL DEFAULT 0,
    score_exfiltration double precision NOT NULL DEFAULT 0,
    score_toxicity     double precision NOT NULL DEFAULT 0,
    score_pii          double precision NOT NULL DEFAULT 0,
    writes             bigint      NOT NULL DEFAULT 0,
    last_session       text,
    updated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, store, owner)
);

-- Who cleared a store, why, and what was cleared. Append-only for the app.
CREATE TABLE memory_declassifications (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    store           text        NOT NULL,
    owner           text        NOT NULL,
    declassified_by text        NOT NULL CHECK (declassified_by <> ''),
    reason          text        NOT NULL CHECK (reason <> ''),
    cleared_taint   text[]      NOT NULL,
    cleared_scores  jsonb       NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['memory_labels', 'memory_declassifications']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON %I TO fw_app', t);
    END LOOP;
END $$;
REVOKE UPDATE ON memory_declassifications FROM fw_app;
