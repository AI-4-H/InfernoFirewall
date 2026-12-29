//! Active health probes (M10). The gateway's probe worker asks each backend's
//! health endpoint on a timer; this module is the store side: the cross-tenant
//! target list, read through a narrow `SECURITY DEFINER` function like the
//! delivery workers, and the narrow write for one backend's observed health.
//! Routing reads `health` on `crate::catalog::Route`.

use fw_schema::TenantId;
use sqlx::Row;
use uuid::Uuid;

use crate::PgPool;
use crate::Result;

/// One backend to probe: a catalog entry itself or one of its extra backends.
pub struct ProbeTarget {
    pub tenant: Uuid,
    pub backend: Uuid,
    pub provider: String,
    pub base_url: String,
    pub probe_path: String,
}

pub async fn targets(pool: &PgPool) -> Result<Vec<ProbeTarget>> {
    let rows = sqlx::query(
        "SELECT tenant_id, backend_id, provider_name, base_url, probe_path \
           FROM fw_probe_targets()",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ProbeTarget {
            tenant: r.get("tenant_id"),
            backend: r.get("backend_id"),
            provider: r.get("provider_name"),
            base_url: r.get("base_url"),
            probe_path: r.get("probe_path"),
        })
        .collect())
}

/// Record what one probe pass saw for one backend. Only that backend is
/// touched, and only for the tenant that owns it.
pub async fn set_health(
    pool: &PgPool,
    tenant: TenantId,
    backend: Uuid,
    health: &str,
) -> Result<bool> {
    let row = sqlx::query("SELECT fw_set_health($1, $2, $3)")
        .bind(tenant.0)
        .bind(backend)
        .bind(health)
        .fetch_one(pool)
        .await?;
    Ok(row.get::<bool, _>(0))
}
