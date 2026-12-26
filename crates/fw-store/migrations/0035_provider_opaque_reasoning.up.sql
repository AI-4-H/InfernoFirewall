-- Opaque reasoning from this provider: encrypted reasoning blobs and the
-- signatures on reasoning text (OpenRouter's `reasoning_details` `data` and
-- `signature`). Nobody can read them, so they cannot be scanned; agents send
-- them back so the model keeps its thinking across tool calls (Anthropic
-- requires that with extended thinking and tools).
--   strip: removed before the agent sees the response (the default).
--   pass:  delivered unchanged; readable reasoning is still decided.
ALTER TABLE providers
    ADD COLUMN opaque_reasoning text NOT NULL DEFAULT 'strip'
        CHECK (opaque_reasoning IN ('strip', 'pass'));
