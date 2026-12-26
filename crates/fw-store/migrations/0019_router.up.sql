-- M10: trust classes and model routing.
--
-- Every provider declares how far its operator trusts it with data:
-- self_hosted (inside the customer's own boundary), private (a contracted,
-- dedicated or no-retention deployment), public (a shared commercial API).
-- Existing providers become public, the least trusted, so nothing loosens.
ALTER TABLE providers
    ADD COLUMN trust_class text NOT NULL DEFAULT 'public'
        CHECK (trust_class IN ('self_hosted', 'private', 'public'));

-- A catalog entry's own provider and upstream name stay its primary backend,
-- so a tenant that changes nothing routes exactly as before. These columns
-- say how to choose among the primary and any extra backends below.
ALTER TABLE model_catalog
    ADD COLUMN strategy text NOT NULL DEFAULT 'priority'
        CHECK (strategy IN ('priority', 'weighted', 'least_latency', 'cost')),
    ADD COLUMN failover_on_429 boolean NOT NULL DEFAULT false,
    ADD COLUMN weight integer NOT NULL DEFAULT 1 CHECK (weight >= 0),
    ADD COLUMN price_in numeric,
    ADD COLUMN price_out numeric,
    -- M11: a model to send to instead when outbound data rules refuse every
    -- backend of this one (named in the catalog, never chosen by the gateway).
    ADD COLUMN dlp_fallback_model text;

-- Extra backends for a catalog entry, tried after or alongside the primary.
CREATE TABLE model_backends (
    tenant_id     uuid    NOT NULL REFERENCES tenants (id),
    id            uuid    NOT NULL DEFAULT gen_random_uuid(),
    model_id      uuid    NOT NULL,
    provider_id   uuid    NOT NULL,
    upstream_name text    NOT NULL,
    priority      integer NOT NULL DEFAULT 1,
    weight        integer NOT NULL DEFAULT 1 CHECK (weight >= 0),
    price_in      numeric,
    price_out     numeric,
    enabled       boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, model_id) REFERENCES model_catalog (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, provider_id) REFERENCES providers (tenant_id, id)
);
ALTER TABLE model_backends ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON model_backends
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON model_backends TO fw_app;
