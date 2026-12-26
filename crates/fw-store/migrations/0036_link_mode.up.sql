-- What link stripping removes from model output, per tenant:
--   all:    every URL to a host not on the allow-list, links and images (the default);
--   images: only what a client fetches by itself (images, anything in an HTML
--           tag, reference definitions, encoded URLs); a link the reader has
--           to click stays;
--   off:    nothing.
ALTER TABLE session_config
    ADD COLUMN link_mode text NOT NULL DEFAULT 'all'
        CHECK (link_mode IN ('all', 'images', 'off'));
