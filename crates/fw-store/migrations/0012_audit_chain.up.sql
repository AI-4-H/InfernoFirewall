-- M7: tamper-evident audit log. Every decision is a link in a per-(tenant, node)
-- SHA-256 chain; signed checkpoints pin the chain head; an export cursor per
-- (tenant, node, sink) makes event export at-least-once.

ALTER TABLE decisions
    ADD COLUMN principal_id  uuid,
    ADD COLUMN reason_code   text,
    ADD COLUMN reason        text,
    -- The human approval this decision involved (requested, found pending,
    -- denied, or spent), so a held call can be followed from request to outcome.
    ADD COLUMN approval_id   uuid,
    ADD COLUMN stage_latency jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN preprocessing text;

CREATE INDEX decisions_approval_idx ON decisions (tenant_id, approval_id) WHERE approval_id IS NOT NULL;

-- Exact conversions between Postgres timestamps and microseconds since the
-- epoch (what the hash covers), without floating-point drift.
CREATE FUNCTION fw_from_micros(us bigint) RETURNS timestamptz
LANGUAGE sql IMMUTABLE AS $$
    SELECT timestamptz 'epoch'
         + (us / 1000000)::double precision * interval '1 second'
         + (us % 1000000)::double precision * interval '1 microsecond';
$$;
CREATE FUNCTION fw_to_micros(t timestamptz) RETURNS bigint
LANGUAGE sql IMMUTABLE AS $$
    SELECT round(extract(epoch from t) * 1000000)::bigint;
$$;

-- The head of each chain. Appenders lock this row, so two writers (even two
-- gateways configured with the same node id) can never fork a chain. It is a
-- convenience, not evidence: `fw audit verify` recomputes the chain from the
-- records themselves.
CREATE TABLE audit_heads (
    tenant_id  uuid        NOT NULL,
    node_id    text        NOT NULL,
    seq        bigint      NOT NULL,
    head_hash  bytea       NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, node_id)
);

CREATE FUNCTION audit_heads_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.seq <= OLD.seq THEN
        RAISE EXCEPTION 'audit head for % / % can only move forward', OLD.tenant_id, OLD.node_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER audit_heads_guard BEFORE UPDATE ON audit_heads
    FOR EACH ROW EXECUTE FUNCTION audit_heads_guard();

-- Checkpoints carry the public key that signed them, so verification needs no
-- secret. (Pin the expected key when verifying to detect re-signed history.)
ALTER TABLE checkpoints ADD COLUMN public_key bytea NOT NULL DEFAULT ''::bytea;
ALTER TABLE checkpoints ALTER COLUMN public_key DROP DEFAULT;

-- Sequence numbers are per node, so cursors are too.
ALTER TABLE export_cursors DROP CONSTRAINT export_cursors_pkey;
ALTER TABLE export_cursors ADD COLUMN node_id text NOT NULL DEFAULT '';
ALTER TABLE export_cursors ALTER COLUMN node_id DROP DEFAULT;
ALTER TABLE export_cursors ADD PRIMARY KEY (tenant_id, node_id, sink);

ALTER TABLE audit_heads ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_heads
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE ON audit_heads TO fw_app;

-- Background work is not tied to one tenant, but fw_app is. These narrow
-- SECURITY DEFINER functions answer only the questions that work needs.
CREATE FUNCTION fw_audit_tenants(p_node text) RETURNS SETOF uuid
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT tenant_id FROM audit_heads WHERE node_id = p_node;
$$;
REVOKE ALL ON FUNCTION fw_audit_tenants(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_audit_tenants(text) TO fw_app;

-- Age in seconds of the oldest approval still waiting for a human (0 if none).
CREATE FUNCTION fw_approval_queue_age() RETURNS double precision
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::double precision
      FROM approvals WHERE state = 'pending';
$$;
REVOKE ALL ON FUNCTION fw_approval_queue_age() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_approval_queue_age() TO fw_app;

-- Distinct policy bundle and model hashes currently active (no tenant ids).
CREATE FUNCTION fw_active_hashes() RETURNS TABLE (kind text, hash text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT 'bundle'::text, content_hash FROM policy_active
    UNION
    SELECT 'model'::text, a.onnx_sha256
      FROM model_active m JOIN model_artifacts a ON a.tenant_id = m.tenant_id AND a.id = m.artifact_id;
$$;
REVOKE ALL ON FUNCTION fw_active_hashes() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_active_hashes() TO fw_app;
