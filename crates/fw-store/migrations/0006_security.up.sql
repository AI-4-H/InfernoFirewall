-- Application role, tenant isolation (row-level security) and immutability.
DO $$
BEGIN
    CREATE ROLE fw_app NOLOGIN;
EXCEPTION
    WHEN duplicate_object THEN NULL;   -- role already exists
    WHEN unique_violation THEN NULL;   -- concurrent CREATE ROLE race
END $$;

GRANT USAGE ON SCHEMA public TO fw_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO fw_app;
-- Append-only tables: the application role cannot change or remove rows.
REVOKE UPDATE, DELETE, TRUNCATE ON decisions, decisions_default, policy_bundles, checkpoints FROM fw_app;
-- Partitions created later by the owner-run partition job get no privileges
-- for fw_app; inserts go through the parent table, so the application role can
-- append but never touch a partition directly.

-- Every tenant-scoped table is isolated by the app.tenant_id setting.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'principals', 'api_keys', 'providers', 'model_catalog', 'principal_model_grants',
        'tools', 'policy_bundles', 'policy_active', 'model_artifacts', 'model_active',
        'sessions', 'session_events', 'approvals', 'decisions', 'payloads', 'checkpoints',
        'export_cursors']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
    END LOOP;
END $$;

-- tenants: a tenant can only see itself.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON tenants
    USING (id = current_setting('app.tenant_id', true)::uuid);

-- API key lookup must happen before the tenant is known, so it goes through a
-- narrow SECURITY DEFINER function owned by the migration role (which is not
-- subject to row-level security) rather than a blanket RLS bypass.
CREATE FUNCTION fw_authenticate(p_key_hash bytea)
RETURNS TABLE (key_id uuid, tenant_id uuid, principal_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    UPDATE api_keys k
       SET last_used_at = now()
     WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
 RETURNING k.id, k.tenant_id, k.principal_id;
$$;
REVOKE ALL ON FUNCTION fw_authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_authenticate(bytea) TO fw_app;
