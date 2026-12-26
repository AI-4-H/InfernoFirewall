-- M2: Cedar policy engine support.

-- Model access is decided by Cedar policy now, not by a grants table.
DROP TABLE principal_model_grants;

-- Team membership feeds Cedar's principal hierarchy.
ALTER TABLE principals ADD COLUMN teams text[] NOT NULL DEFAULT '{}';

-- Tool registry: what the model sees, and how arguments map to typed policy facets.
ALTER TABLE tools
    ADD COLUMN description text  NOT NULL DEFAULT '',
    ADD COLUMN facets      jsonb NOT NULL DEFAULT '{}'::jsonb;

-- A bundle is self-contained: policies + schema + the tool registry and models
-- it was built against, so replay never depends on mutable tables.
ALTER TABLE policy_bundles
    ADD COLUMN tier       text  NOT NULL DEFAULT 'dev' CHECK (tier IN ('dev', 'prod')),
    ADD COLUMN registry   jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN invariants jsonb NOT NULL DEFAULT '[]'::jsonb;

-- A bundle that failed validation cannot be activated, whatever the client does.
CREATE FUNCTION fw_check_policy_activation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM policy_bundles b
         WHERE b.tenant_id = NEW.tenant_id
           AND b.content_hash = NEW.content_hash
           AND b.validation ->> 'ok' = 'true'
    ) THEN
        RAISE EXCEPTION 'policy bundle % has not passed validation and cannot be activated',
            NEW.content_hash USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER policy_active_validated
    BEFORE INSERT OR UPDATE ON policy_active
    FOR EACH ROW EXECUTE FUNCTION fw_check_policy_activation();

-- Nodes LISTEN on this channel and reload the tenant's bundle.
CREATE FUNCTION fw_notify_policy_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('fw_policy_changed', NEW.tenant_id::text);
    RETURN NEW;
END $$;

CREATE TRIGGER policy_active_notify
    AFTER INSERT OR UPDATE ON policy_active
    FOR EACH ROW EXECUTE FUNCTION fw_notify_policy_change();

-- Authentication now also returns what policy needs to know about the caller.
DROP FUNCTION fw_authenticate(bytea);
CREATE FUNCTION fw_authenticate(p_key_hash bytea)
RETURNS TABLE (key_id uuid, tenant_id uuid, principal_id uuid,
               kind text, display_name text, teams text[])
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH hit AS (
        UPDATE api_keys k
           SET last_used_at = now()
         WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
     RETURNING k.id, k.tenant_id, k.principal_id
    )
    SELECT hit.id, hit.tenant_id, hit.principal_id, p.kind, p.display_name, p.teams
      FROM hit
      JOIN principals p ON p.tenant_id = hit.tenant_id AND p.id = hit.principal_id;
$$;
REVOKE ALL ON FUNCTION fw_authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_authenticate(bytea) TO fw_app;
