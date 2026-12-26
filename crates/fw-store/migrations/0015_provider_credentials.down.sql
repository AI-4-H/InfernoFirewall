ALTER TABLE providers
    DROP CONSTRAINT providers_credential_complete,
    DROP COLUMN credential_key_id,
    DROP COLUMN credential_nonce,
    DROP COLUMN credential_sealed;
