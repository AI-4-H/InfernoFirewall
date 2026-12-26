-- Immutable policy bundles with a per-tenant active pointer; same for models.
CREATE TABLE policy_bundles (
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    content_hash  text        NOT NULL,
    cedar_policies text       NOT NULL,
    cedar_schema  text        NOT NULL,
    entities      jsonb       NOT NULL DEFAULT '[]'::jsonb,
    author        text        NOT NULL,
    validation    jsonb       NOT NULL DEFAULT '{}'::jsonb,
    analyzer      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, content_hash)
);

CREATE TABLE policy_active (
    tenant_id    uuid        PRIMARY KEY REFERENCES tenants (id),
    content_hash text        NOT NULL,
    activated_by text        NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, content_hash) REFERENCES policy_bundles (tenant_id, content_hash)
);

CREATE TABLE model_artifacts (
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    name         text        NOT NULL,
    onnx_sha256  text        NOT NULL,
    thresholds   jsonb       NOT NULL DEFAULT '{}'::jsonb,
    calibration  jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE model_active (
    tenant_id    uuid        PRIMARY KEY REFERENCES tenants (id),
    artifact_id  uuid        NOT NULL,
    activated_by text        NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, artifact_id) REFERENCES model_artifacts (tenant_id, id)
);
