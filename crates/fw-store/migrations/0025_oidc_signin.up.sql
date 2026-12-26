-- OIDC sign-in lookup (M8). The login happens before any tenant is known, so
-- the lookup goes through a narrow SECURITY DEFINER function, as key auth
-- does: it answers for exactly one named tenant and changes nothing. A wrong
-- tenant name is indistinguishable from a subject that does not exist.
CREATE FUNCTION fw_oidc_principal(p_tenant_name text, p_subject text)
RETURNS TABLE (tenant_id uuid, principal_id uuid, display_name text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT t.id, pr.id, pr.display_name
      FROM tenants t
      JOIN principals pr ON pr.tenant_id = t.id
     WHERE t.name = p_tenant_name AND pr.oidc_subject = p_subject;
$$;
REVOKE ALL ON FUNCTION fw_oidc_principal(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_oidc_principal(text, text) TO fw_app;
