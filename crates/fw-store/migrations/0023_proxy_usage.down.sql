-- Proxy rows do not fit the narrower checks, so they go first.
DELETE FROM usage_events WHERE path = 'proxy' OR usage_source = 'proxy';

ALTER TABLE usage_events DROP CONSTRAINT IF EXISTS usage_events_usage_source_check;
ALTER TABLE usage_events
    ADD CONSTRAINT usage_events_usage_source_check
    CHECK (usage_source IN ('reported', 'estimated', 'none'));

ALTER TABLE usage_events DROP CONSTRAINT IF EXISTS usage_events_path_check;
ALTER TABLE usage_events
    ADD CONSTRAINT usage_events_path_check
    CHECK (path IN ('chat', 'mcp'));
