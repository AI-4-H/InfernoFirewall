DROP FUNCTION fw_authenticate(bytea);
DROP POLICY tenant_self ON tenants;
ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;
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
        EXECUTE format('DROP POLICY tenant_isolation ON %I', t);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;
