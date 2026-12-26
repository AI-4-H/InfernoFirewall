DROP FUNCTION fw_authenticate(bytea);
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

DROP TRIGGER policy_active_notify ON policy_active;
DROP FUNCTION fw_notify_policy_change();
DROP TRIGGER policy_active_validated ON policy_active;
DROP FUNCTION fw_check_policy_activation();

ALTER TABLE policy_bundles DROP COLUMN invariants, DROP COLUMN registry, DROP COLUMN tier;
ALTER TABLE tools DROP COLUMN facets, DROP COLUMN description;
ALTER TABLE principals DROP COLUMN teams;

CREATE TABLE principal_model_grants (
    tenant_id    uuid NOT NULL,
    principal_id uuid NOT NULL,
    model_id     uuid NOT NULL,
    PRIMARY KEY (tenant_id, principal_id, model_id),
    FOREIGN KEY (tenant_id, principal_id) REFERENCES principals (tenant_id, id),
    FOREIGN KEY (tenant_id, model_id) REFERENCES model_catalog (tenant_id, id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON principal_model_grants TO fw_app;
ALTER TABLE principal_model_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON principal_model_grants
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
