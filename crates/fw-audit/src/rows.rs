//! Reading chain rows back from `decisions`.

use sqlx::postgres::PgRow;
use sqlx::Row;
use uuid::Uuid;

use crate::record::{Record, Sealed, GENESIS};

/// A stored row: the record as it can be re-hashed, and the hashes as stored.
#[derive(Debug, Clone)]
pub struct Stored {
    pub sealed: Sealed,
    pub stored_prev: Option<Vec<u8>>,
    pub stored_hash: Option<Vec<u8>>,
}

impl Stored {
    /// Read a row selected with the standard column list.
    pub fn from_pg_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        from_row(r)
    }

    pub fn seq(&self) -> i64 {
        self.sealed.seq
    }
    pub fn record(&self) -> &Record {
        &self.sealed.record
    }
}

pub const COLUMNS: &str = "tenant_id, node_id, seq, id, fw_to_micros(created_at) AS created_us,
    session_id, event_kind, facts, scores, rules_fired, verdict, bundle_hash, model_hash,
    latency_us, prev_hash, record_hash, principal_id, reason_code, reason, approval_id,
    stage_latency, preprocessing, host(client_ip) AS client_ip";

pub fn from_row(r: &PgRow) -> Result<Stored, sqlx::Error> {
    let stored_prev: Option<Vec<u8>> = r.try_get("prev_hash")?;
    let stored_hash: Option<Vec<u8>> = r.try_get("record_hash")?;
    let prev: [u8; 32] = stored_prev
        .as_deref()
        .and_then(|p| <[u8; 32]>::try_from(p).ok())
        .unwrap_or(GENESIS);
    let tenant: Uuid = r.try_get("tenant_id")?;
    Ok(Stored {
        sealed: Sealed {
            node: r.try_get("node_id")?,
            seq: r.try_get("seq")?,
            created_us: r.try_get("created_us")?,
            prev_hash: prev,
            record: Record {
                tenant,
                id: r.try_get("id")?,
                session_id: r.try_get("session_id")?,
                principal: r.try_get("principal_id")?,
                event_kind: r.try_get("event_kind")?,
                facts: r.try_get("facts")?,
                scores: r.try_get("scores")?,
                rules_fired: r.try_get("rules_fired")?,
                verdict: r.try_get("verdict")?,
                reason_code: r.try_get("reason_code")?,
                reason: r.try_get("reason")?,
                bundle_hash: r.try_get("bundle_hash")?,
                model_hash: r.try_get("model_hash")?,
                latency_us: r.try_get("latency_us")?,
                stage_latency: r.try_get("stage_latency")?,
                approval_id: r.try_get("approval_id")?,
                preprocessing: r.try_get("preprocessing")?,
                client: r
                    .try_get::<Option<String>, _>("client_ip")?
                    .and_then(|s| s.parse().ok()),
            },
        },
        stored_prev,
        stored_hash,
    })
}
