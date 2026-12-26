-- M18: manual kill switch. An operator block is an event row that can only
-- stop. Block rows are frozen once written — no edit, no undo, no delete —
-- and a release is a new event row that names the block it releases, so what
-- was active at a decision time stays provable after release. The application
-- role inserts and reads, nothing else. Row-level security as everywhere.
CREATE TABLE kill_switches (
    id              uuid        NOT NULL,
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    event           text        NOT NULL CHECK (event IN ('block', 'release')),
    target_kind     text        NOT NULL CHECK (target_kind IN ('session','principal','tool','model')),
    target          text        NOT NULL CHECK (target <> ''),
    -- Optional narrowing: a hit counts only when the decision matches.
    scope_principal text        CHECK (scope_principal IS NULL OR scope_principal <> ''),
    scope_session   text        CHECK (scope_session IS NULL OR scope_session <> ''),
    -- Required: a page must name why the switch was pulled.
    reason          text        NOT NULL CHECK (reason <> ''),
    actor           text        NOT NULL CHECK (actor <> ''),
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- Optional. When set, the block stops counting past it; history keeps it.
    expires_at      timestamptz,
    -- A release row names the block it releases; a block row names nothing.
    release_of      uuid,
    FOREIGN KEY (tenant_id, release_of) REFERENCES kill_switches (tenant_id, id),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE kill_switches ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kill_switches
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT ON kill_switches TO fw_app;

CREATE FUNCTION kill_switches_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'kill switch % is frozen once written; a release is a new event row', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;
CREATE TRIGGER kill_switches_freeze BEFORE UPDATE OR DELETE ON kill_switches
    FOR EACH ROW EXECUTE FUNCTION kill_switches_freeze();

CREATE INDEX kill_switches_block_idx ON kill_switches (tenant_id, target_kind, target)
    WHERE event = 'block';
CREATE INDEX kill_switches_list_idx ON kill_switches (tenant_id, created_at DESC);
