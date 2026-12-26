-- Preserve existing model/backend prices when crossing the M16 unit change.
-- fw_store::migrate durably marks pre-M16 rates before applying migration 20,
-- or when an operator explicitly confirms legacy rates on an M16 database.
-- Existing M16 rates without that marker, and new entries, are per million.
ALTER TABLE model_catalog ADD COLUMN IF NOT EXISTS price_unit text NOT NULL DEFAULT 'usd_per_1m_tokens';
ALTER TABLE model_backends ADD COLUMN IF NOT EXISTS price_unit text NOT NULL DEFAULT 'usd_per_1m_tokens';

UPDATE model_catalog
   SET price_in = price_in * 1000, price_out = price_out * 1000, price_unit = 'usd_per_1m_tokens'
 WHERE price_unit = 'usd_per_1k_tokens';
UPDATE model_backends
   SET price_in = price_in * 1000, price_out = price_out * 1000, price_unit = 'usd_per_1m_tokens'
 WHERE price_unit = 'usd_per_1k_tokens';

ALTER TABLE model_catalog ALTER COLUMN price_unit SET DEFAULT 'usd_per_1m_tokens',
    ADD CONSTRAINT model_price_unit CHECK (price_unit = 'usd_per_1m_tokens');
ALTER TABLE model_backends ALTER COLUMN price_unit SET DEFAULT 'usd_per_1m_tokens',
    ADD CONSTRAINT backend_price_unit CHECK (price_unit = 'usd_per_1m_tokens');
