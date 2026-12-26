-- M11: fingerprints of registered documents. The plaintext is never stored.
-- A tenant has an HMAC key sealed under the master key like a credential, and
-- each registered set stores keyed hashes of overlapping normalized word
-- shingles; a request matches a set when it contains at least match_window
-- consecutive shingles the set has. Sets are immutable: re-register by removing
-- and adding, so the application role cannot rewrite a fingerprint.
CREATE TABLE fingerprint_keys (
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    sealed      bytea       NOT NULL,
    nonce       bytea       NOT NULL,
    key_id      text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id)
);
ALTER TABLE fingerprint_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON fingerprint_keys
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT ON fingerprint_keys TO fw_app;

CREATE TABLE fingerprint_sets (
    tenant_id     uuid      NOT NULL REFERENCES tenants (id),
    id            uuid      NOT NULL DEFAULT gen_random_uuid(),
    name          text      NOT NULL,
    match_window  int       NOT NULL DEFAULT 40 CHECK (match_window BETWEEN 3 AND 200),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);
ALTER TABLE fingerprint_sets ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON fingerprint_sets
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, DELETE ON fingerprint_sets TO fw_app;

CREATE TABLE fingerprints (
    tenant_id  uuid   NOT NULL,
    set_id     uuid   NOT NULL,
    hash       bytea  NOT NULL CHECK (octet_length(hash) = 32),
    PRIMARY KEY (tenant_id, set_id, hash),
    FOREIGN KEY (tenant_id, set_id) REFERENCES fingerprint_sets (tenant_id, id)
        ON DELETE CASCADE
);
ALTER TABLE fingerprints ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON fingerprints
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT ON fingerprints TO fw_app;
