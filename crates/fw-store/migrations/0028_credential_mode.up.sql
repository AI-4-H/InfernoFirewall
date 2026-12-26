-- M12: per-provider credential handling for provider-shaped paths.
-- `inject` is the gateway's own credential (sealed or environment); `passthrough`
-- forwards the client's key as it arrives and stores nothing; `none` sends no
-- credential. The audit fact for a passthrough request keeps only a SHA-256
-- prefix of the key, never the key itself.
ALTER TABLE providers ADD COLUMN credential_mode text NOT NULL DEFAULT 'inject'
    CHECK (credential_mode IN ('inject', 'passthrough', 'none'));
