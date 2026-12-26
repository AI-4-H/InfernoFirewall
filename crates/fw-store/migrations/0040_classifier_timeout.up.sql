-- A tenant's own time limit for the tier-1 classifier, in milliseconds.
-- NULL keeps the gateway's default (FW_CLASSIFIER_TIMEOUT_MS).
ALTER TABLE detection_config
    ADD COLUMN classifier_timeout_ms integer
        CHECK (classifier_timeout_ms BETWEEN 100 AND 60000);
