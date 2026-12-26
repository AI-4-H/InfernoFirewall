-- Session state (optimistic concurrency), ordered events, durable approvals.
CREATE TABLE sessions (
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    id            text        NOT NULL,
    principal_id  uuid,
    owner_node    text,
    taint         text[]      NOT NULL DEFAULT '{}',
    task_envelope jsonb       NOT NULL DEFAULT '{}'::jsonb,
    budgets       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    event_seq     bigint      NOT NULL DEFAULT 0,
    version       bigint      NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE session_events (
    tenant_id    uuid        NOT NULL,
    session_id   text        NOT NULL,
    seq          bigint      NOT NULL,
    kind         text        NOT NULL
                 CHECK (kind IN ('prompt', 'model_text', 'tool_call_proposed', 'tool_result')),
    source       text        NOT NULL DEFAULT 'unknown',
    data_classes text[]      NOT NULL DEFAULT '{}',
    payload      jsonb       NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, session_id, seq),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

CREATE TABLE approvals (
    tenant_id        uuid        NOT NULL REFERENCES tenants (id),
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    session_id       text        NOT NULL,
    principal_id     uuid,
    tool_name        text        NOT NULL,
    tool_version     text,
    args_hash        text        NOT NULL,
    state            text        NOT NULL DEFAULT 'pending'
                     CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    decider          text,
    idempotency_key  text        NOT NULL,
    expires_at       timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    decided_at       timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX approvals_pending_idx ON approvals (tenant_id, state, expires_at);
