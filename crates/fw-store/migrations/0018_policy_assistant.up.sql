-- M13: the policy assistant, per tenant. Off until an administrator names the
-- catalog model it may use; tool descriptions are left out of its prompt
-- unless switched on, because they are text a tool's author controls.
CREATE TABLE policy_assistant (
    tenant_id            uuid        PRIMARY KEY REFERENCES tenants (id),
    model                text,
    include_descriptions boolean     NOT NULL DEFAULT false,
    updated_by           text        NOT NULL,
    updated_at           timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE policy_assistant ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policy_assistant
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE ON policy_assistant TO fw_app;
