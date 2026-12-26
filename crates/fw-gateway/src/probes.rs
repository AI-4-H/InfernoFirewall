//! Active health probes (M10): on a timer, ask each backend its health
//! endpoint and store what was seen. The probe shares the URL guard and the
//! credential with the console's Test/Scan path (`FW_PROBE_DENY_PRIVATE` —
//! self-hosted providers must be explicitly allowed for this path) but never
//! the breaker, so a probe cannot open a circuit for normal traffic. Only the
//! response status is used; the body is not read. Routing skips a backend the
//! probes have seen fail when another can still answer, and live traffic
//! remains the arbiter.

use fw_schema::TenantId;
use fw_store::{catalog, probes as store, PgPool};

use crate::upstream::Upstream;

pub async fn run_once(pool: &PgPool, up: &Upstream) -> Result<usize, String> {
    let targets = store::targets(pool).await.map_err(|e| e.to_string())?;
    let mut probed = 0;
    for t in targets {
        let tenant = TenantId(t.tenant);
        let Some(route) = catalog::provider_route(pool, tenant, &t.provider)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue; // the provider row went away between the two reads
        };
        let ok = up.health_check(&route, &t.probe_path).await;
        store::set_health(pool, tenant, t.backend, if ok { "ok" } else { "failed" })
            .await
            .map_err(|e| e.to_string())?;
        probed += 1;
    }
    Ok(probed)
}
