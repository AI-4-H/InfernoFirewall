-- Schema 20 also uses per-1M rates, so keep the converted values on rollback.
-- Before downgrading to pre-M16 code, restore a backup or convert rates to
-- per-1K explicitly, as described in docs/upgrade.md.
ALTER TABLE model_catalog DROP COLUMN price_unit;
ALTER TABLE model_backends DROP COLUMN price_unit;
