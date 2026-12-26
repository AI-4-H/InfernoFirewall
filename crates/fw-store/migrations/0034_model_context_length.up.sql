-- The context window a catalog model offers, in tokens, as the operator
-- declared it. `/v1/models` reports it as `context_length`: some agents
-- (Hermes Agent) size their history from it and refuse to start without it.
ALTER TABLE model_catalog
    ADD COLUMN context_length integer CHECK (context_length > 0);
