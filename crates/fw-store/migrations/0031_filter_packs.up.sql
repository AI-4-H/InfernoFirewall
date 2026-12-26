-- M17 content filter packs: activation rows only. Packs themselves are
-- versioned files (filterpacks/*.yaml), not database objects; this table
-- records that a tenant enabled a pack, the exact content hash that was
-- validated at activation, the actions per direction, the stream mode the
-- tenant runs for it, and any exemption principals. Decision records name the
-- pack id, version and hash from this row. Reload follows the bundle path:
-- activation notifies `fw_policy_changed`, the runtime rebuilds the engine.
CREATE TABLE filter_packs (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    -- Pack id (slug), not a uuid: built-in packs have stable names, custom
    -- packs keep the author's id. One activation row per pack per tenant.
    id              text        NOT NULL CHECK (id ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    pack_version    integer     NOT NULL CHECK (pack_version >= 1),
    pack_hash       text        NOT NULL CHECK (pack_hash ~ '^[0-9a-f]{64}$'),
    category        text        NOT NULL CHECK (category <> ''),
    -- Executable content actions at the existing decision points.
    action_in       text        NOT NULL CHECK (action_in IN ('deny', 'record')),
    action_out      text        NOT NULL CHECK (action_out IN ('deny', 'record')),
    -- `immediate` is non-enforcing, so activation refuses a blocking action
    -- paired with it; the effect-denial guarantee only covers `gated`.
    stream_mode     text        NOT NULL DEFAULT 'gated'
                    CHECK (stream_mode IN ('gated', 'immediate')),
    -- Display names or `team:<name>`. `child_safety` packs must have none:
    -- enforcement there is absolute, enforced at activation.
    exemptions      jsonb       NOT NULL DEFAULT '[]',
    -- Canonical rendering of the validated rules, so the detector can rebuild
    -- the tenant pattern set without reading pack files off disk.
    rules           jsonb       NOT NULL,
    enabled         boolean     NOT NULL DEFAULT true,
    activated_by    text        NOT NULL CHECK (activated_by <> ''),
    activated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE filter_packs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON filter_packs
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON filter_packs TO fw_app;
