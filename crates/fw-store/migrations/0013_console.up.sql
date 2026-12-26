-- M8: what the console needs that the tables did not keep.

-- Who activated which bundle, when, replacing what. `policy_active` is only the
-- current pointer, so rollback needs this.
CREATE TABLE policy_activations (
    id            bigserial   PRIMARY KEY,
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    content_hash  text        NOT NULL,
    previous_hash text,
    activated_by  text        NOT NULL,
    activated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX policy_activations_tenant_idx ON policy_activations (tenant_id, id DESC);

CREATE FUNCTION fw_record_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO policy_activations (tenant_id, content_hash, previous_hash, activated_by, activated_at)
        VALUES (NEW.tenant_id, NEW.content_hash, NULL, NEW.activated_by, NEW.activated_at);
    ELSIF NEW.content_hash IS DISTINCT FROM OLD.content_hash THEN
        INSERT INTO policy_activations (tenant_id, content_hash, previous_hash, activated_by, activated_at)
        VALUES (NEW.tenant_id, NEW.content_hash, OLD.content_hash, NEW.activated_by, NEW.activated_at);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER policy_active_history AFTER INSERT OR UPDATE ON policy_active
    FOR EACH ROW EXECUTE FUNCTION fw_record_activation();

-- Bundles already active before this migration.
INSERT INTO policy_activations (tenant_id, content_hash, previous_hash, activated_by, activated_at)
SELECT tenant_id, content_hash, NULL, activated_by, activated_at FROM policy_active;

-- What happened to each tool in the registry: added, status changed, description
-- or pin changed (which sends it back to review), definition edited.
CREATE TABLE tool_history (
    id               bigserial   PRIMARY KEY,
    tenant_id        uuid        NOT NULL REFERENCES tenants (id),
    at               timestamptz NOT NULL DEFAULT now(),
    mcp_server       text        NOT NULL,
    tool_name        text        NOT NULL,
    event            text        NOT NULL CHECK (event IN ('added', 'status', 'description_changed', 'definition')),
    status           text        NOT NULL,
    description_hash text,
    pin_hash         text,
    detail           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- Set by the console (`app.actor`); empty for changes made by the CLI.
    actor            text        NOT NULL DEFAULT ''
);
CREATE INDEX tool_history_tool_idx ON tool_history (tenant_id, mcp_server, tool_name, id DESC);

CREATE FUNCTION fw_record_tool_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    ev text;
    d  jsonb;
BEGIN
    IF TG_OP = 'INSERT' THEN
        ev := 'added';
        d := '{}'::jsonb;
    ELSE
        d := jsonb_build_object('old_status', OLD.status,
                                'old_description_hash', OLD.description_hash,
                                'old_pin_hash', OLD.pin_hash);
        IF NEW.description_hash IS DISTINCT FROM OLD.description_hash
           OR NEW.pin_hash IS DISTINCT FROM OLD.pin_hash THEN
            ev := 'description_changed';
        ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
            ev := 'status';
        ELSIF NEW.args_schema IS DISTINCT FROM OLD.args_schema
           OR NEW.effects IS DISTINCT FROM OLD.effects
           OR NEW.data_classes IS DISTINCT FROM OLD.data_classes
           OR NEW.facets IS DISTINCT FROM OLD.facets THEN
            ev := 'definition';
        ELSE
            RETURN NEW;
        END IF;
    END IF;
    INSERT INTO tool_history (tenant_id, mcp_server, tool_name, event, status, description_hash, pin_hash, detail, actor)
    VALUES (NEW.tenant_id, NEW.mcp_server, NEW.name, ev, NEW.status, NEW.description_hash, NEW.pin_hash, d,
            COALESCE(current_setting('app.actor', true), ''));
    RETURN NEW;
END $$;
CREATE TRIGGER tools_history AFTER INSERT OR UPDATE ON tools
    FOR EACH ROW EXECUTE FUNCTION fw_record_tool_change();

INSERT INTO tool_history (tenant_id, mcp_server, tool_name, event, status, description_hash, pin_hash)
SELECT tenant_id, mcp_server, name, 'added', status, description_hash, pin_hash FROM tools;

-- Enforce (the default) or shadow: in shadow, what policy would deny or hold is
-- let through and recorded as such. One row per tenant, plus its history.
CREATE TABLE enforcement_mode (
    tenant_id  uuid        PRIMARY KEY REFERENCES tenants (id),
    mode       text        NOT NULL CHECK (mode IN ('enforce', 'shadow')),
    changed_by text        NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE enforcement_history (
    id         bigserial   PRIMARY KEY,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    mode       text        NOT NULL,
    changed_by text        NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX enforcement_history_idx ON enforcement_history (tenant_id, id DESC);

CREATE FUNCTION fw_record_mode() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.mode IS DISTINCT FROM OLD.mode THEN
        INSERT INTO enforcement_history (tenant_id, mode, changed_by, changed_at)
        VALUES (NEW.tenant_id, NEW.mode, NEW.changed_by, NEW.changed_at);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER enforcement_mode_history AFTER INSERT OR UPDATE ON enforcement_mode
    FOR EACH ROW EXECUTE FUNCTION fw_record_mode();

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['policy_activations', 'tool_history', 'enforcement_mode', 'enforcement_history'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
            USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
            WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid)$p$, t);
    END LOOP;
END $$;

-- History is append-only for the application role.
GRANT SELECT, INSERT ON policy_activations, tool_history, enforcement_history TO fw_app;
GRANT USAGE ON SEQUENCE policy_activations_id_seq, tool_history_id_seq, enforcement_history_id_seq TO fw_app;
GRANT SELECT, INSERT, UPDATE ON enforcement_mode TO fw_app;

-- The console searches decisions by time within a tenant.
CREATE INDEX decisions_tenant_time_idx ON decisions (tenant_id, created_at DESC, node_id, seq);
