-- What a new session starts with from the same principal's recent sessions
-- (fw_store::session::open), kept apart from what the session's own content
-- scored. A model's suspicion about an earlier session is a reason to ask a
-- person, not proof about this one, so it is stored capped below the score that
-- blocks tool use. And because only a session's own scores are carried on, the
-- window ends: suspicion used to be copied from session to session for as long
-- as the principal kept opening new ones.
ALTER TABLE sessions
    ADD COLUMN carried_injection    double precision NOT NULL DEFAULT 0,
    ADD COLUMN carried_exfiltration double precision NOT NULL DEFAULT 0,
    ADD COLUMN carried_toxicity     double precision NOT NULL DEFAULT 0;
