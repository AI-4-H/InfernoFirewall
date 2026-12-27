DROP FUNCTION IF EXISTS fw_prune_approval_args(integer);

CREATE OR REPLACE FUNCTION approvals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.session_id IS DISTINCT FROM OLD.session_id
       OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
       OR NEW.tool_name IS DISTINCT FROM OLD.tool_name
       OR NEW.tool_version IS DISTINCT FROM OLD.tool_version
       OR NEW.args_hash IS DISTINCT FROM OLD.args_hash
       OR NEW.args IS DISTINCT FROM OLD.args
       OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by THEN
        RAISE EXCEPTION 'approval % is immutable except for its decision', OLD.id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state = OLD.state THEN
        IF NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'approval % is already %', OLD.id, OLD.state
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT ((OLD.state = 'pending'  AND NEW.state IN ('approved', 'denied', 'expired'))
         OR (OLD.state = 'approved' AND NEW.state IN ('consumed', 'expired'))) THEN
        RAISE EXCEPTION 'approval % cannot move from % to %', OLD.id, OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- A decision and a use are only valid before the deadline.
    IF NEW.state IN ('approved', 'denied', 'consumed') AND OLD.expires_at <= now() THEN
        RAISE EXCEPTION 'approval % has expired', OLD.id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state = 'consumed' THEN
        NEW.consumed_at := now();
    ELSIF NEW.state IN ('approved', 'denied') THEN
        NEW.decided_at := now();
    ELSIF NEW.state = 'expired' THEN
        NEW.decided_at := COALESCE(OLD.decided_at, now());
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION fw_authenticate(p_key_hash bytea)
RETURNS TABLE (key_id uuid, tenant_id uuid, principal_id uuid,
               kind text, display_name text, teams text[], key_tags jsonb)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH hit AS (
        UPDATE api_keys k
           SET last_used_at = now()
         WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
     RETURNING k.id, k.tenant_id, k.principal_id, k.tags
    )
    SELECT hit.id, hit.tenant_id, hit.principal_id, p.kind, p.display_name, p.teams, hit.tags
      FROM hit
      JOIN principals p ON p.tenant_id = hit.tenant_id AND p.id = hit.principal_id;
$$;

-- A key past its date would work again: it is revoked instead.
UPDATE api_keys SET revoked_at = expires_at WHERE revoked_at IS NULL AND expires_at <= now();
ALTER TABLE api_keys DROP COLUMN IF EXISTS expires_at;

DO $$
BEGIN
    IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
        GRANT INSERT, UPDATE, DELETE ON public._sqlx_migrations TO fw_app;
    END IF;
END $$;
