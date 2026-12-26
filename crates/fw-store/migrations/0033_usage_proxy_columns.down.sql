ALTER TABLE usage_hourly DROP COLUMN IF EXISTS proxy_rows,
    DROP COLUMN IF EXISTS proxy_connections,
    DROP COLUMN IF EXISTS proxy_closed,
    DROP COLUMN IF EXISTS proxy_denied,
    DROP COLUMN IF EXISTS proxy_errors,
    DROP COLUMN IF EXISTS proxy_bytes_in,
    DROP COLUMN IF EXISTS proxy_bytes_out;
