-- Model provider credentials entered in the console, sealed at rest the way MCP
-- server credentials are (AES-256-GCM under FW_MASTER_KEY). The ciphertext is
-- bound to the tenant, the provider name and its base URL, so a credential
-- cannot be sent anywhere but the URL it was entered for; changing the URL
-- clears it (see admin::upsert_provider).
ALTER TABLE providers
    ADD COLUMN credential_sealed bytea,
    ADD COLUMN credential_nonce  bytea,
    ADD COLUMN credential_key_id text,
    ADD CONSTRAINT providers_credential_complete
        CHECK ((credential_sealed IS NULL) = (credential_nonce IS NULL)
           AND (credential_sealed IS NULL) = (credential_key_id IS NULL));
