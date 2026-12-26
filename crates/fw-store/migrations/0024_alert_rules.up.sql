-- M7 alert rules: conditions on committed decisions that tell an operator.
-- A rule matches a decision by verdict and reason code, fires at most once
-- per decision, and never more often than its cooldown. Delivery goes through
-- an already-configured approver notifier (webhook, Slack or email), so the
-- message follows the same outbox rules: at-least-once, lease-shared,
-- arguments never leave the database.
CREATE TABLE alert_rules (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    name            text        NOT NULL CHECK (name <> ''),
    -- Empty matches anything; both are exact (no wildcards).
    match_verdict   text        NOT NULL DEFAULT '',
    match_code      text        NOT NULL DEFAULT '',
    cooldown_secs   integer     NOT NULL DEFAULT 300 CHECK (cooldown_secs >= 0),
    -- Which approval notifier receives the message.
    notifier        text        NOT NULL CHECK (notifier <> ''),
    enabled         boolean     NOT NULL DEFAULT true,
    last_fired_at   timestamptz,
    created_by      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE alert_notifications (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    rule_id         uuid        NOT NULL,
    -- No foreign key to `decisions`: it is partitioned (M4 rule). The enqueue
    -- happens in the same transaction as the decision, so this id always
    -- names a committed row.
    decision_id     uuid        NOT NULL,
    notifier        text        NOT NULL,
    state           text        NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'sent', 'failed')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, rule_id, decision_id),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES alert_rules (tenant_id, id)
);
CREATE INDEX alert_notifications_due_idx ON alert_notifications (next_attempt_at) WHERE state = 'pending';

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['alert_rules', 'alert_notifications']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO fw_app', t);
    END LOOP;
END $$;

-- Lease up to `p_limit` due alert notifications, mirroring
-- `fw_claim_notifications`: each row goes to one worker, a crashed worker's
-- rows come back after the lease.
CREATE FUNCTION fw_claim_alert_notifications(p_limit integer, p_lease_secs integer)
RETURNS TABLE (tenant_id uuid, id uuid, attempts integer)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    UPDATE alert_notifications n
       SET attempts = n.attempts + 1,
           next_attempt_at = now() + make_interval(secs => p_lease_secs)
     WHERE (n.tenant_id, n.id) IN (
            SELECT d.tenant_id, d.id FROM alert_notifications d
             WHERE d.state = 'pending' AND d.next_attempt_at <= now()
             ORDER BY d.next_attempt_at
             LIMIT p_limit
               FOR UPDATE SKIP LOCKED)
 RETURNING n.tenant_id, n.id, n.attempts;
$$;
REVOKE ALL ON FUNCTION fw_claim_alert_notifications(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_claim_alert_notifications(integer, integer) TO fw_app;
