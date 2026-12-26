-- M5: MCP gateway. Upstream servers (with their credentials sealed at rest)
-- and the pin of each tool as it was last seen.

CREATE TABLE mcp_servers (
    tenant_id         uuid        NOT NULL REFERENCES tenants (id),
    -- The namespace tools appear under: `<name>.<tool>` to the agent,
    -- `<name>/<tool>` in policy.
    name              text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9_-]{0,31}$'),
    url               text        NOT NULL CHECK (url ~ '^https?://'),
    enabled           boolean     NOT NULL DEFAULT true,
    -- Which header carries the credential upstream, and the sealed secret.
    -- The agent's own API key is never forwarded; this is what is sent.
    credential_header text        NOT NULL DEFAULT 'Authorization',
    credential_sealed bytea,
    credential_nonce  bytea,
    credential_key_id text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name),
    CHECK ((credential_sealed IS NULL) = (credential_nonce IS NULL)
       AND (credential_sealed IS NULL) = (credential_key_id IS NULL))
);

ALTER TABLE mcp_servers ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_servers
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_servers TO fw_app;

-- The pin (hash of description, input schema and annotations) the registry
-- entry was recorded with, and what the description scan found.
ALTER TABLE tools
    ADD COLUMN pin_hash text,
    ADD COLUMN scan     jsonb NOT NULL DEFAULT '{}'::jsonb;
