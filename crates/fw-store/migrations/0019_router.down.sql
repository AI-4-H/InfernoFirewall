DROP TABLE model_backends;
ALTER TABLE model_catalog
    DROP COLUMN dlp_fallback_model, DROP COLUMN price_out, DROP COLUMN price_in,
    DROP COLUMN weight, DROP COLUMN failover_on_429, DROP COLUMN strategy;
ALTER TABLE providers DROP COLUMN trust_class;
