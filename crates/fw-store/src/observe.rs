//! Cross-tenant questions the metrics endpoint asks. They go through narrow
//! SECURITY DEFINER functions and return no tenant identifiers.

use crate::{PgPool, Result};

/// Age in seconds of the oldest approval still waiting for a human (0 if none).
pub async fn approval_queue_age(pool: &PgPool) -> Result<f64> {
    Ok(sqlx::query_scalar("SELECT fw_approval_queue_age()")
        .fetch_one(pool)
        .await?)
}

/// Distinct active hashes as `(kind, hash)`, kind being `bundle` or `model`.
pub async fn active_hashes(pool: &PgPool) -> Result<Vec<(String, String)>> {
    Ok(
        sqlx::query_as("SELECT kind, hash FROM fw_active_hashes() ORDER BY 1, 2")
            .fetch_all(pool)
            .await?,
    )
}
