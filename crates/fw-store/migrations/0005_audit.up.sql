-- Append-only audit records, partitioned by day, plus payloads, checkpoints
-- and export cursors.
CREATE TABLE decisions (
    tenant_id   uuid        NOT NULL,
    node_id     text        NOT NULL,
    seq         bigint      NOT NULL,
    id          uuid        NOT NULL DEFAULT gen_random_uuid(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    session_id  text        NOT NULL,
    event_kind  text        NOT NULL,
    facts       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    scores      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    rules_fired text[]      NOT NULL DEFAULT '{}',
    verdict     text        NOT NULL,
    bundle_hash text,
    model_hash  text,
    latency_us  integer     NOT NULL DEFAULT 0,
    prev_hash   bytea,
    record_hash bytea,
    -- M16: the client the request came from, as the middleware resolved it
    -- under the tenant's ip_mode. A stored fact of the connection, never
    -- part of the hash bytes.
    client_ip   inet,
    PRIMARY KEY (tenant_id, node_id, seq, created_at)
) PARTITION BY RANGE (created_at);

CREATE INDEX decisions_session_idx ON decisions (tenant_id, session_id, created_at);
CREATE INDEX decisions_client_idx ON decisions (tenant_id, client_ip, created_at);

-- Catch-all so an insert never fails if the daily job is late; the job keeps
-- it empty by creating partitions ahead of time.
CREATE TABLE decisions_default PARTITION OF decisions DEFAULT;

-- Create one daily partition (idempotent).
CREATE FUNCTION fw_create_decisions_partition(day date) RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
    part text := 'decisions_' || to_char(day, 'YYYYMMDD');
BEGIN
    IF to_regclass(part) IS NULL THEN
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF decisions FOR VALUES FROM (%L) TO (%L)',
            part, day::timestamptz, (day + 1)::timestamptz);
    END IF;
    RETURN part;
END $$;

-- Create today's partition plus `days_ahead` future ones.
CREATE FUNCTION fw_ensure_decisions_partitions(days_ahead integer DEFAULT 2) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    i integer;
BEGIN
    FOR i IN 0..days_ahead LOOP
        PERFORM fw_create_decisions_partition(current_date + i);
    END LOOP;
    RETURN days_ahead + 1;
END $$;

-- Detach (not drop) partitions older than the retention window so an
-- operator can archive them before deleting.
CREATE FUNCTION fw_detach_decisions_partitions(retention_days integer) RETURNS SETOF text
LANGUAGE plpgsql AS $$
DECLARE
    part record;
    part_day date;
BEGIN
    FOR part IN
        SELECT c.relname
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname = 'decisions' AND c.relname ~ '^decisions_[0-9]{8}$'
    LOOP
        part_day := to_date(substr(part.relname, 11), 'YYYYMMDD');
        IF part_day < current_date - retention_days THEN
            EXECUTE format('ALTER TABLE decisions DETACH PARTITION %I', part.relname);
            RETURN NEXT part.relname;
        END IF;
    END LOOP;
END $$;

SELECT fw_ensure_decisions_partitions(2);

CREATE TABLE payloads (
    tenant_id   uuid        NOT NULL,
    decision_id uuid        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    body        bytea       NOT NULL,
    redacted    boolean     NOT NULL DEFAULT false,
    expires_at  timestamptz,
    PRIMARY KEY (tenant_id, decision_id)
);

CREATE TABLE checkpoints (
    tenant_id  uuid        NOT NULL,
    node_id    text        NOT NULL,
    seq        bigint      NOT NULL,
    head_hash  bytea       NOT NULL,
    signature  bytea       NOT NULL,
    key_id     text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, node_id, seq)
);

CREATE TABLE export_cursors (
    tenant_id uuid        NOT NULL,
    sink      text        NOT NULL,
    last_seq  bigint      NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sink)
);
