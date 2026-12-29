-- Which running process uses which name (FW_NODE_ID, FW_PROXY_NODE). A name
-- stands for one audit chain, one set of metrics and one export worker, so two
-- processes must not share it.
CREATE TABLE gateway_nodes (
    name       text        PRIMARY KEY,
    -- Made anew by every process.
    instance   uuid        NOT NULL,
    kind       text        NOT NULL,
    host       text        NOT NULL DEFAULT '',
    version    text        NOT NULL DEFAULT '',
    -- Goes up every two seconds while the process lives. Whether it does is
    -- all that counts, so no clocks have to agree.
    beat       bigint      NOT NULL DEFAULT 0,
    started_at timestamptz NOT NULL DEFAULT now(),
    seen_at    timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON gateway_nodes TO fw_app;
