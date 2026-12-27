-- Keys that stop working by themselves. Without a date a key works until it is
-- revoked, as before.
ALTER TABLE api_keys ADD COLUMN expires_at timestamptz;

CREATE OR REPLACE FUNCTION fw_authenticate(p_key_hash bytea)
RETURNS TABLE (key_id uuid, tenant_id uuid, principal_id uuid,
               kind text, display_name text, teams text[], key_tags jsonb)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH hit AS (
        UPDATE api_keys k
           SET last_used_at = now()
         WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
           AND (k.expires_at IS NULL OR k.expires_at > now())
     RETURNING k.id, k.tenant_id, k.principal_id, k.tags
    )
    SELECT hit.id, hit.tenant_id, hit.principal_id, p.kind, p.display_name, p.teams, hit.tags
      FROM hit
      JOIN principals p ON p.tenant_id = hit.tenant_id AND p.id = hit.principal_id;
$$;

-- The arguments of a call held for approval are text that passed through, like
-- the session log, and go when its entries of that age go. The hash of the
-- arguments stays, so the record still says which call it was. Only an approval
-- that is over loses them, and not on its first day, whoever asks.
CREATE OR REPLACE FUNCTION approvals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.args = '' AND OLD.args <> ''
       AND OLD.state NOT IN ('pending', 'approved')
       AND COALESCE(OLD.consumed_at, OLD.decided_at, OLD.expires_at) < now() - interval '1 day'
       AND to_jsonb(NEW) - 'args' = to_jsonb(OLD) - 'args' THEN
        RETURN NEW;
    END IF;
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

-- Takes the arguments out of up to `batch` approvals and returns how many; call
-- it until that is less than `batch`. The gateway runs this hourly.
CREATE FUNCTION fw_prune_approval_args(batch integer) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH gone AS (
        UPDATE approvals SET args = ''
         WHERE ctid = ANY (ARRAY(
            SELECT a.ctid
              FROM tenants t
              LEFT JOIN session_log_settings s ON s.tenant_id = t.id
              JOIN approvals a ON a.tenant_id = t.id AND a.args <> ''
               AND a.state NOT IN ('pending', 'approved')
               AND COALESCE(a.consumed_at, a.decided_at, a.expires_at)
                   < now() - GREATEST(make_interval(days => COALESCE(s.retention_days, 30)),
                                      interval '1 day 1 minute')
             LIMIT batch))
        RETURNING 1
    )
    SELECT count(*) FROM gone
$$;
REVOKE ALL ON FUNCTION fw_prune_approval_args(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_prune_approval_args(integer) TO fw_app;

-- The application reads which migrations ran. Only their owner writes it.
DO $$
BEGIN
    IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public._sqlx_migrations FROM fw_app;
    END IF;
END $$;
