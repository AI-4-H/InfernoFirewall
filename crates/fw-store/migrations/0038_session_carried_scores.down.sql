ALTER TABLE sessions
    DROP COLUMN IF EXISTS carried_toxicity,
    DROP COLUMN IF EXISTS carried_exfiltration,
    DROP COLUMN IF EXISTS carried_injection;
