-- The hourly rollup must carry the proxy counters, so reports over long
-- windows see the same numbers as the raw rows. A separate migration so
-- databases already at version 20 gain the columns without a checksum
-- rewrite.
ALTER TABLE usage_hourly
    ADD COLUMN proxy_rows        bigint NOT NULL DEFAULT 0,
    ADD COLUMN proxy_connections bigint NOT NULL DEFAULT 0,
    ADD COLUMN proxy_closed      bigint NOT NULL DEFAULT 0,
    ADD COLUMN proxy_denied      bigint NOT NULL DEFAULT 0,
    ADD COLUMN proxy_errors      bigint NOT NULL DEFAULT 0,
    ADD COLUMN proxy_bytes_in    bigint NOT NULL DEFAULT 0,
    ADD COLUMN proxy_bytes_out   bigint NOT NULL DEFAULT 0;
