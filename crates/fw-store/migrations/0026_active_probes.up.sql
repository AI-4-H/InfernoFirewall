-- M10: active health probes. Until now a backend was known to be unwell only
-- when live traffic failed against it. The probe worker asks each backend its
-- health endpoint on a timer and stores what it saw; routing skips a backend
-- the probes have seen fail when another can still answer, and the breaker
-- still decides for live traffic.
ALTER TABLE model_catalog
    ADD COLUMN probe_path text NOT NULL DEFAULT '/health' CHECK (probe_path LIKE '/%'),
    ADD COLUMN health     text NOT NULL DEFAULT 'unknown'
        CHECK (health IN ('unknown', 'ok', 'failed')),
    ADD COLUMN health_checked_at timestamptz;

ALTER TABLE model_backends
    ADD COLUMN probe_path text NOT NULL DEFAULT '/health' CHECK (probe_path LIKE '/%'),
    ADD COLUMN health     text NOT NULL DEFAULT 'unknown'
        CHECK (health IN ('unknown', 'ok', 'failed')),
    ADD COLUMN health_checked_at timestamptz;

-- The probe worker runs as fw_app but must see every tenant's backends, like
-- the delivery workers: a narrow SECURITY DEFINER function owned by the
-- migration role (which is not subject to row-level security). Read-only.
CREATE FUNCTION fw_probe_targets()
RETURNS TABLE (tenant_id uuid, backend_id uuid, provider_name text, base_url text, probe_path text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT m.tenant_id, m.id AS backend_id, p.name, p.base_url, m.probe_path
      FROM model_catalog m
      JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
     WHERE m.enabled
    UNION ALL
    SELECT b.tenant_id, b.id, p.name, p.base_url, b.probe_path
      FROM model_backends b
      JOIN providers p ON p.tenant_id = b.tenant_id AND p.id = b.provider_id
     WHERE b.enabled
     ORDER BY tenant_id, backend_id;
$$;
REVOKE ALL ON FUNCTION fw_probe_targets() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_probe_targets() TO fw_app;

-- The narrow write: one backend's health, for the tenant that owns it.
CREATE FUNCTION fw_set_health(p_tenant uuid, p_backend uuid, p_health text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE updated boolean;
BEGIN
    IF p_health NOT IN ('ok', 'failed') THEN
        RETURN false;
    END IF;
    UPDATE model_catalog SET health = p_health, health_checked_at = now()
      WHERE tenant_id = p_tenant AND id = p_backend;
    updated := FOUND;
    IF NOT updated THEN
        UPDATE model_backends SET health = p_health, health_checked_at = now()
          WHERE tenant_id = p_tenant AND id = p_backend;
        updated := FOUND;
    END IF;
    RETURN updated;
END;
$$;
REVOKE ALL ON FUNCTION fw_set_health(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_set_health(uuid, uuid, text) TO fw_app;
