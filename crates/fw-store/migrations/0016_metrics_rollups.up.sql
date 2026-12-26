-- Per-tenant metrics for the console's metrics panel: one row per tenant, node
-- and 10-second bucket, summed across nodes when read. Telemetry, not evidence:
-- the gateway writes it best effort and prunes rows older than two days.
CREATE TABLE metrics_rollups (
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    node_id      text        NOT NULL,
    bucket_start timestamptz NOT NULL,
    width_secs   integer     NOT NULL CHECK (width_secs > 0),
    data         jsonb       NOT NULL,
    PRIMARY KEY (tenant_id, node_id, bucket_start)
);
CREATE INDEX metrics_rollups_time_idx ON metrics_rollups (tenant_id, bucket_start);

ALTER TABLE metrics_rollups ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON metrics_rollups
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON metrics_rollups TO fw_app;
