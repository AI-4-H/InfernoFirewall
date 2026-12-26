-- A new session starts with what the same principal's recent sessions learned
-- (fw_store::session::open). This index finds those sessions.
CREATE INDEX sessions_principal_recent_idx ON sessions (tenant_id, principal_id, updated_at);
