-- M6: durable approvals. A held call becomes a row a human can decide; the
-- decision is bound to the exact call (principal, tool, version, session and
-- canonical-arguments hash), is single use, and expires.

ALTER TABLE approvals
    -- Canonical JSON of the arguments exactly as hashed, so the approver sees
    -- what they are approving and the hash can be re-checked.
    ADD COLUMN args          text        NOT NULL DEFAULT '',
    ADD COLUMN call_id       text,
    ADD COLUMN requested_by  text        NOT NULL DEFAULT '',
    ADD COLUMN reason_code   text        NOT NULL DEFAULT 'approval_required',
    ADD COLUMN reason        text        NOT NULL DEFAULT '',
    ADD COLUMN decider_id    uuid,
    ADD COLUMN decision_note text,
    ADD COLUMN consumed_at   timestamptz;

-- Nobody approves their own call. (Break-glass decisions from the CLI carry no
-- decider_id and are recorded as `cli:<operator>` in `decider`.)
ALTER TABLE approvals
    ADD CONSTRAINT approvals_no_self_approval
    CHECK (decider_id IS NULL OR principal_id IS NULL OR decider_id <> principal_id);
ALTER TABLE approvals
    ADD CONSTRAINT approvals_decided_consistent
    CHECK ((state = 'pending') = (decided_at IS NULL AND consumed_at IS NULL)
        OR state IN ('expired'));

-- At most one open (pending or approved) approval per exact call, so a retry
-- finds the same row instead of asking the approver again.
CREATE UNIQUE INDEX approvals_one_open_idx
    ON approvals (tenant_id, session_id, principal_id, tool_name, args_hash)
 WHERE state IN ('pending', 'approved');
CREATE INDEX approvals_list_idx ON approvals (tenant_id, created_at DESC);
CREATE INDEX approvals_open_expiry_idx ON approvals (expires_at) WHERE state IN ('pending', 'approved');

-- The state machine, enforced where it cannot be bypassed by application code:
--   pending  -> approved | denied | expired
--   approved -> consumed | expired
-- and nothing else moves, and what the approval is *for* never changes.
CREATE FUNCTION approvals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER approvals_guard BEFORE UPDATE ON approvals
    FOR EACH ROW EXECUTE FUNCTION approvals_guard();
-- Approvals are a record: they can expire but are never removed by the app.
REVOKE DELETE, TRUNCATE ON approvals FROM fw_app;

ALTER TABLE session_config
    -- How long a held call waits for a human, per tenant.
    ADD COLUMN approval_ttl_secs integer NOT NULL DEFAULT 3600
        CHECK (approval_ttl_secs BETWEEN 30 AND 2592000);

-- Where approvers are told. The destination (URL, secret, recipients) is
-- sealed under the master key like an MCP credential.
CREATE TABLE approval_notifiers (
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    name          text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9_-]{0,31}$'),
    kind          text        NOT NULL CHECK (kind IN ('webhook', 'slack', 'email')),
    enabled       boolean     NOT NULL DEFAULT true,
    config_sealed bytea       NOT NULL,
    config_nonce  bytea       NOT NULL,
    config_key_id text        NOT NULL,
    created_by    text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

-- One row per (approval, notifier): written in the same transaction as the
-- approval, delivered by a worker with retries.
CREATE TABLE approval_notifications (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    approval_id     uuid        NOT NULL,
    notifier        text        NOT NULL,
    state           text        NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'sent', 'failed')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, approval_id, notifier),
    FOREIGN KEY (tenant_id, approval_id) REFERENCES approvals (tenant_id, id)
);
CREATE INDEX approval_notifications_due_idx ON approval_notifications (next_attempt_at) WHERE state = 'pending';

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['approval_notifiers', 'approval_notifications']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO fw_app', t);
    END LOOP;
END $$;

-- The background jobs work across tenants, which row-level security does not
-- allow the application role to do directly. Each is a narrow function owned by
-- the migration role, like `fw_authenticate`.
CREATE FUNCTION fw_expire_approvals() RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH e AS (
        UPDATE approvals SET state = 'expired'
         WHERE state IN ('pending', 'approved') AND expires_at <= now()
     RETURNING 1)
    SELECT count(*) FROM e;
$$;
REVOKE ALL ON FUNCTION fw_expire_approvals() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_expire_approvals() TO fw_app;

-- Lease up to `p_limit` due notifications: push their next attempt out by the
-- lease so a crashed worker's rows come back, and count the attempt.
CREATE FUNCTION fw_claim_notifications(p_limit integer, p_lease_secs integer)
RETURNS TABLE (tenant_id uuid, id uuid, attempts integer)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    UPDATE approval_notifications n
       SET attempts = n.attempts + 1,
           next_attempt_at = now() + make_interval(secs => p_lease_secs)
     WHERE (n.tenant_id, n.id) IN (
            SELECT d.tenant_id, d.id FROM approval_notifications d
             WHERE d.state = 'pending' AND d.next_attempt_at <= now()
             ORDER BY d.next_attempt_at
             LIMIT p_limit
               FOR UPDATE SKIP LOCKED)
 RETURNING n.tenant_id, n.id, n.attempts;
$$;
REVOKE ALL ON FUNCTION fw_claim_notifications(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_claim_notifications(integer, integer) TO fw_app;
