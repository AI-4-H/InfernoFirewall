-- Optional collection of text to train and test a detection model on. Off
-- unless a tenant turns it on (`fw collect set --enabled true`). A sample holds
-- no person, key, address or session: only the text, masked and sealed under
-- FW_MASTER_KEY, what the detector scored it, and what a reviewer said it was.
CREATE TABLE collection_settings (
    tenant_id      uuid        PRIMARY KEY REFERENCES tenants (id),
    enabled        boolean     NOT NULL DEFAULT false,
    -- Share of the text that was not flagged. Flagged text is always taken.
    sample_percent double precision NOT NULL DEFAULT 1 CHECK (sample_percent BETWEEN 0 AND 100),
    retention_days integer     NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 365),
    daily_limit    integer     NOT NULL DEFAULT 500 CHECK (daily_limit BETWEEN 1 AND 100000),
    changed_by     text        NOT NULL CHECK (changed_by <> ''),
    changed_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE training_samples (
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    id          uuid        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    source      text        NOT NULL CHECK (source IN ('user', 'tool')),
    reason      text        NOT NULL CHECK (reason IN ('flagged', 'sample')),
    text_sealed bytea       NOT NULL,
    text_nonce  bytea       NOT NULL,
    text_key_id text        NOT NULL,
    scores      jsonb       NOT NULL,
    -- What scored it: the classifier's name and the preprocessing version.
    scored_by   text        NOT NULL,
    label       text        CHECK (label IN ('injection', 'benign')),
    labelled_by text,
    labelled_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    CHECK ((label IS NULL) = (labelled_by IS NULL))
);
CREATE INDEX training_samples_age_idx ON training_samples (tenant_id, created_at);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['collection_settings', 'training_samples']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t);
    END LOOP;
END $$;

-- The gateway adds samples and counts them. It does not read them back.
GRANT SELECT ON collection_settings TO fw_app;
GRANT INSERT, SELECT (tenant_id, created_at) ON training_samples TO fw_app;

-- Every tenant's retention, whether or not it still collects. The gateway runs
-- this hourly; like the other cross-tenant jobs it is a narrow function owned
-- by the migration role.
CREATE FUNCTION fw_prune_training_samples() RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    WITH gone AS (
        DELETE FROM training_samples t
         WHERE t.created_at < now() - make_interval(days => COALESCE(
                   (SELECT s.retention_days FROM collection_settings s WHERE s.tenant_id = t.tenant_id), 30))
        RETURNING 1
    )
    SELECT count(*) FROM gone
$$;
REVOKE ALL ON FUNCTION fw_prune_training_samples() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fw_prune_training_samples() TO fw_app;
