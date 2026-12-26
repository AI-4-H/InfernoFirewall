use std::collections::BTreeMap;

use fw_schema::TenantId;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::secrets::Sealed;
use crate::{tenant_tx, Result};

/// Where a requested model name routes: one backend.
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub tenant: Uuid,
    pub model_id: Uuid,
    pub public_name: String,
    pub upstream_name: String,
    pub provider: String,
    pub provider_kind: String,
    pub base_url: String,
    /// Environment variable holding the provider credential, if any.
    pub api_key_env: Option<String>,
    /// `inject`, `passthrough` or `none` (M12): what the upstream request is
    /// sent with. `passthrough` uses the client's own key for that request
    /// only; it is never stored, and records keep just its SHA-256 prefix.
    pub credential_mode: String,
    /// A credential entered in the console, sealed; it opens with the master
    /// key and `secrets::provider_credential_aad`. Takes precedence over
    /// `api_key_env`.
    pub credential: Option<Sealed>,
    /// `self_hosted`, `private` or `public` (M10), as the operator declared.
    pub trust: String,
    /// The extra backend this is, or `None` for the catalog entry's own.
    pub backend: Option<Uuid>,
    pub priority: i32,
    pub weight: i32,
    /// What the probe worker last saw at this backend's health endpoint:
    /// `unknown` until first probed, then `ok` or `failed` (M10).
    pub health: String,
    /// Declared price in USD per 1M input and output tokens: the backend's
    /// (or catalog entry's) own, else the provider's default (M16).
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
    pub price_cached_in: Option<f64>,
    /// `backend`, `model`, `provider`, or `none`: where the prices came from.
    pub priced_from: &'static str,
    /// Ask an OpenAI-compatible server for usage on streams (M16).
    pub inject_usage: bool,
    /// Deliver this provider's opaque reasoning (encrypted blobs, signatures)
    /// to the agent unchanged; otherwise it is removed.
    pub pass_opaque_reasoning: bool,
}

impl Route {
    /// A stable key for per-backend state (breaker, latency). Tenant-scoped: a
    /// breaker opened by one tenant must not shade another tenant's view of the
    /// same backend.
    pub fn backend_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.tenant, self.provider, self.base_url, self.upstream_name
        )
    }
}

/// Every backend that may serve a model name, and how to choose among them.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelRoutes {
    pub strategy: String,
    pub failover_on_429: bool,
    /// M11: the catalog's chosen alternative when outbound rules refuse all.
    pub dlp_fallback_model: Option<String>,
    /// The primary backend first, then the extra ones by priority.
    pub backends: Vec<Route>,
}

/// Resolve `public_name` to a provider route. `None` means the model does not
/// exist or is disabled. Whether a *principal* may use it is a policy decision
/// (Cedar `call_model`), made by the caller; callers answer "not permitted" and
/// "does not exist" the same way so names cannot be probed.
pub async fn resolve_route(
    pool: &PgPool,
    tenant: TenantId,
    public_name: &str,
) -> Result<Option<Route>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let row = sqlx::query(
        "SELECT m.id, m.public_name, m.upstream_name, p.name AS provider, p.kind, p.base_url,
                p.api_key_env, p.credential_sealed, p.credential_nonce, p.credential_key_id,
                p.trust_class, p.credential_mode, m.weight, p.inject_usage, p.opaque_reasoning,
                m.price_in::float8 AS price_in, m.price_out::float8 AS price_out,
                m.price_cached_in::float8 AS price_cached_in, m.health,
                p.price_in::float8 AS p_in, p.price_out::float8 AS p_out,
                p.price_cached_in::float8 AS p_cached
           FROM model_catalog m
           JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
          WHERE m.tenant_id = $1 AND m.public_name = $2 AND m.enabled",
    )
    .bind(tenant.0)
    .bind(public_name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map(|r| {
        let sealed: Option<Vec<u8>> = r.get("credential_sealed");
        let price = |c: &str| -> Option<f64> { r.try_get::<Option<f64>, _>(c).ok().flatten() };
        let (price_in, price_out, price_cached_in, priced_from) = prices(
            [
                price("price_in"),
                price("price_out"),
                price("price_cached_in"),
            ],
            [price("p_in"), price("p_out"), price("p_cached")],
            "model",
        );
        Route {
            trust: r.get("trust_class"),
            backend: None,
            priority: 0,
            weight: r.get("weight"),
            price_in,
            price_out,
            price_cached_in,
            priced_from,
            inject_usage: r.get("inject_usage"),
            pass_opaque_reasoning: r.get::<String, _>("opaque_reasoning") == "pass",
            health: r.get("health"),
            tenant: tenant.0,
            model_id: r.get("id"),
            public_name: r.get("public_name"),
            upstream_name: r.get("upstream_name"),
            provider: r.get("provider"),
            provider_kind: r.get("kind"),
            base_url: r.get("base_url"),
            api_key_env: r.get("api_key_env"),
            credential_mode: r.get("credential_mode"),
            credential: sealed.map(|ciphertext| Sealed {
                ciphertext,
                nonce: r.get("credential_nonce"),
                key_id: r.get("credential_key_id"),
            }),
        }
    }))
}

/// A route-shaped view of a provider row alone, for probes that need its URL
/// and credential but no model: no prices, no backend.
pub async fn provider_route(pool: &PgPool, tenant: TenantId, name: &str) -> Result<Option<Route>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let row = sqlx::query(
        "SELECT name, kind, base_url, api_key_env, credential_sealed, credential_nonce,
                credential_key_id, trust_class, credential_mode
           FROM providers WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant.0)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map(|r| {
        let sealed: Option<Vec<u8>> = r.get("credential_sealed");
        Route {
            trust: r.get("trust_class"),
            backend: None,
            priority: 0,
            weight: 1,
            price_in: None,
            price_out: None,
            price_cached_in: None,
            priced_from: "none",
            inject_usage: false,
            pass_opaque_reasoning: false,
            health: "unknown".into(),
            tenant: tenant.0,
            model_id: Uuid::nil(),
            public_name: String::new(),
            upstream_name: String::new(),
            provider: r.get("name"),
            provider_kind: r.get("kind"),
            base_url: r.get("base_url"),
            api_key_env: r.get("api_key_env"),
            credential_mode: r.get("credential_mode"),
            credential: sealed.map(|ciphertext| Sealed {
                ciphertext,
                nonce: r.get("credential_nonce"),
                key_id: r.get("credential_key_id"),
            }),
        }
    }))
}

/// The prices a route charges: its own when it has any, else its provider's
/// default (for a self-hosted provider, the tenant's internal rate).
fn prices(
    own: [Option<f64>; 3],
    provider: [Option<f64>; 3],
    own_name: &'static str,
) -> (Option<f64>, Option<f64>, Option<f64>, &'static str) {
    let priced = |p: &[Option<f64>; 3]| p[0].is_some() || p[1].is_some();
    let ([i, o, c], from) = if priced(&own) {
        (own, own_name)
    } else if priced(&provider) {
        (provider, "provider")
    } else {
        ([None; 3], "none")
    };
    (i, o, c, from)
}

/// All enabled models in the tenant's catalog; the caller filters by policy.
pub async fn list_models(pool: &PgPool, tenant: TenantId) -> Result<Vec<String>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let rows = sqlx::query(
        "SELECT m.public_name
           FROM model_catalog m
          WHERE m.tenant_id = $1 AND m.enabled
          ORDER BY m.public_name",
    )
    .bind(tenant.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.into_iter().map(|r| r.get("public_name")).collect())
}

/// Declared context windows (tokens) per enabled catalog name, for
/// `/v1/models`. Models without one are absent.
pub async fn context_lengths(pool: &PgPool, tenant: TenantId) -> Result<BTreeMap<String, i32>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let rows = sqlx::query_as::<_, (String, i32)>(
        "SELECT public_name, context_length FROM model_catalog
          WHERE tenant_id = $1 AND enabled AND context_length IS NOT NULL",
    )
    .bind(tenant.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.into_iter().collect())
}

/// Declared prices per catalog name, USD per million tokens (the model's own,
/// else the provider's default), for the panel's estimated cost.
pub async fn model_prices(pool: &PgPool, tenant: TenantId) -> Result<BTreeMap<String, (f64, f64)>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let rows = sqlx::query_as::<_, (String, Option<f64>, Option<f64>)>(
        "SELECT m.public_name,
                COALESCE(m.price_in::float8, p.price_in::float8),
                COALESCE(m.price_out::float8, p.price_out::float8)
           FROM model_catalog m
           JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
          WHERE m.tenant_id = $1 AND m.enabled
          ORDER BY 1",
    )
    .bind(tenant.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|(n, i, o)| (n, (i.unwrap_or(0.0), o.unwrap_or(0.0))))
        .collect())
}

/// Every enabled backend for `public_name`, primary first. `None` when the
/// name is unknown or disabled. Extra backends on a provider with a sealed
/// credential carry it like the primary does.
pub async fn resolve_routes(
    pool: &PgPool,
    tenant: TenantId,
    public_name: &str,
) -> Result<Option<ModelRoutes>> {
    let Some(primary) = resolve_route(pool, tenant, public_name).await? else {
        return Ok(None);
    };
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let m = sqlx::query(
        "SELECT strategy, failover_on_429, dlp_fallback_model FROM model_catalog
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(primary.model_id)
    .fetch_one(&mut *tx)
    .await?;
    let rows = sqlx::query(
        "SELECT b.id, b.upstream_name, b.priority, b.weight,
                b.price_in::float8 AS price_in, b.price_out::float8 AS price_out,
                b.price_cached_in::float8 AS price_cached_in,
                p.price_in::float8 AS p_in, p.price_out::float8 AS p_out,
                p.price_cached_in::float8 AS p_cached, p.inject_usage, p.opaque_reasoning, b.health,
                p.name AS provider, p.kind, p.base_url, p.api_key_env, p.trust_class,
                p.credential_mode,
                p.credential_sealed, p.credential_nonce, p.credential_key_id
           FROM model_backends b
           JOIN providers p ON p.tenant_id = b.tenant_id AND p.id = b.provider_id
          WHERE b.tenant_id = $1 AND b.model_id = $2 AND b.enabled
          ORDER BY b.priority, b.upstream_name",
    )
    .bind(tenant.0)
    .bind(primary.model_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut backends = vec![primary.clone()];
    for r in rows {
        let sealed: Option<Vec<u8>> = r.get("credential_sealed");
        let (price_in, price_out, price_cached_in, priced_from) = prices(
            [
                r.get("price_in"),
                r.get("price_out"),
                r.get("price_cached_in"),
            ],
            [r.get("p_in"), r.get("p_out"), r.get("p_cached")],
            "backend",
        );
        backends.push(Route {
            tenant: tenant.0,
            model_id: primary.model_id,
            public_name: primary.public_name.clone(),
            upstream_name: r.get("upstream_name"),
            provider: r.get("provider"),
            provider_kind: r.get("kind"),
            base_url: r.get("base_url"),
            api_key_env: r.get("api_key_env"),
            credential_mode: r.get("credential_mode"),
            credential: sealed.map(|ciphertext| Sealed {
                ciphertext,
                nonce: r.get("credential_nonce"),
                key_id: r.get("credential_key_id"),
            }),
            trust: r.get("trust_class"),
            backend: Some(r.get("id")),
            priority: r.get("priority"),
            weight: r.get("weight"),
            price_in,
            price_out,
            price_cached_in,
            priced_from,
            inject_usage: r.get("inject_usage"),
            pass_opaque_reasoning: r.get::<String, _>("opaque_reasoning") == "pass",
            health: r.get("health"),
        });
    }
    Ok(Some(ModelRoutes {
        strategy: m.get("strategy"),
        failover_on_429: m.get("failover_on_429"),
        dlp_fallback_model: m.get("dlp_fallback_model"),
        backends,
    }))
}

/// The provider addresses a tenant's catalog points at, as host and port (the
/// URL's own port, or its scheme's default). The forward proxy (M12) answers
/// `CONNECT` only for these, so the allowlist cannot drift from what an
/// operator actually approved: a provider that was approved for one address
/// cannot be reached through another, and neither can another port on its host.
pub async fn catalog_endpoints(pool: &PgPool, tenant: TenantId) -> Result<Vec<(String, u16)>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let rows = sqlx::query("SELECT base_url FROM providers WHERE tenant_id = $1 ORDER BY name")
        .bind(tenant.0)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut endpoints = Vec::new();
    for r in rows {
        let base_url: String = r.get("base_url");
        // A base URL is checked when it is stored; a name that cannot be read as
        // one is not allowed to open a tunnel.
        if let Ok(url) = crate::netguard::check_url(&base_url) {
            if let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) {
                endpoints.push((host.to_string(), port));
            }
        }
    }
    Ok(endpoints)
}
