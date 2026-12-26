-- Upstream providers, the model names users can pick, and the tool registry.
CREATE TABLE providers (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    id         uuid        NOT NULL DEFAULT gen_random_uuid(),
    name       text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('openai', 'vllm', 'anthropic')),
    base_url   text        NOT NULL,
    -- Name of the environment variable holding the provider credential. The
    -- secret never lives in the database; encrypted-at-rest credentials with
    -- an external key come later.
    api_key_env text,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE model_catalog (
    tenant_id     uuid        NOT NULL,
    id            uuid        NOT NULL DEFAULT gen_random_uuid(),
    public_name   text        NOT NULL,
    provider_id   uuid        NOT NULL,
    upstream_name text        NOT NULL,
    enabled       boolean     NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, public_name),
    FOREIGN KEY (tenant_id, provider_id) REFERENCES providers (tenant_id, id)
);

-- Per-principal allowlist (replaced by Cedar in M2).
CREATE TABLE principal_model_grants (
    tenant_id    uuid NOT NULL,
    principal_id uuid NOT NULL,
    model_id     uuid NOT NULL,
    PRIMARY KEY (tenant_id, principal_id, model_id),
    FOREIGN KEY (tenant_id, principal_id) REFERENCES principals (tenant_id, id),
    FOREIGN KEY (tenant_id, model_id) REFERENCES model_catalog (tenant_id, id)
);

CREATE TABLE tools (
    tenant_id        uuid        NOT NULL REFERENCES tenants (id),
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    name             text        NOT NULL,
    mcp_server       text        NOT NULL DEFAULT '',
    args_schema      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    effects          text[]      NOT NULL DEFAULT '{}',
    data_classes     text[]      NOT NULL DEFAULT '{}',
    description_hash text,
    -- A changed description flips status to needs_review.
    status           text        NOT NULL DEFAULT 'needs_review'
                     CHECK (status IN ('approved', 'needs_review', 'blocked')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, mcp_server, name)
);
