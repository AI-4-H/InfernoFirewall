-- Proxy traffic is a usage ledger row too: it has identity, bytes and duration,
-- but no tokens or model answer. Keep it out of the chat/tool sums and count it
-- as proxy-specific usage.
ALTER TABLE usage_events DROP CONSTRAINT IF EXISTS usage_events_path_check;
ALTER TABLE usage_events
    ADD CONSTRAINT usage_events_path_check
    CHECK (path IN ('chat', 'mcp', 'proxy'));

ALTER TABLE usage_events DROP CONSTRAINT IF EXISTS usage_events_usage_source_check;
ALTER TABLE usage_events
    ADD CONSTRAINT usage_events_usage_source_check
    CHECK (usage_source IN ('reported', 'estimated', 'none', 'proxy'));
