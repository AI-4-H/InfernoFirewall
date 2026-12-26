-- Per-tenant detection settings: pattern overrides for tier 0. (Calibrated
-- classifier thresholds live with the model artifact in `model_artifacts`.)
CREATE TABLE detection_config (
    tenant_id  uuid        PRIMARY KEY REFERENCES tenants (id),
    patterns   jsonb       NOT NULL DEFAULT '{}'::jsonb,
    updated_by text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE detection_config ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detection_config
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON detection_config TO fw_app;

-- A model artifact needs to say which classifier produced it and which
-- calibration set and settings the thresholds came from, so a decision can be
-- tied back to them.
ALTER TABLE model_artifacts
    ADD COLUMN backend text NOT NULL DEFAULT 'onnx',
    ADD COLUMN created_by text NOT NULL DEFAULT 'unknown';
