//! Per-tenant metrics for the console's metrics panel, as the gateway keeps
//! them: tunnels are added into this node's open 10-second buckets, and the
//! buckets are written to `metrics_rollups` when they close.
//!
//! Recording takes one short lock and never waits on Postgres. Writing is best
//! effort: a failed write drops the bucket and counts it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fw_metrics::rollup::{bounded, bucket_floor, prunes, Bucket, OpenBuckets, BUCKET_SECS};
use fw_store::db::LONG_LIMIT;
use fw_store::{console, PgPool};
use uuid::Uuid;

#[derive(Default)]
struct Shared {
    open: OpenBuckets<Uuid>,
    written: AtomicU64,
    dropped: AtomicU64,
}

#[derive(Clone)]
pub struct RollupWriter {
    shared: Arc<Shared>,
    pool: PgPool,
    node: String,
}

impl RollupWriter {
    /// Start writing this node's buckets as they close, aligned to the clock
    /// so every node's buckets share boundaries.
    pub fn spawn(pool: PgPool, node: String) -> Self {
        let w = Self {
            shared: Arc::new(Shared::default()),
            pool,
            node,
        };
        let task = w.clone();
        tokio::spawn(async move {
            loop {
                let now = SystemTime::now();
                let next = bucket_floor(now) + BUCKET_SECS;
                let wait = UNIX_EPOCH + Duration::from_secs(next);
                tokio::time::sleep(wait.duration_since(now).unwrap_or_default()).await;
                let (start, open) = task.shared.open.take();
                task.write(start, &open).await;
            }
        });
        w
    }

    /// Write the open buckets now (at shutdown). They stay open, so a later
    /// write of the same bucket stores the full total.
    pub async fn flush(&self) -> std::result::Result<(), String> {
        let (start, open) = self.shared.open.snapshot();
        let before = self.shared.dropped.load(Ordering::Relaxed);
        self.write(start, &open).await;
        match self.shared.dropped.load(Ordering::Relaxed) - before {
            0 => Ok(()),
            n => Err(format!("{n} metrics rollups dropped")),
        }
    }

    pub fn record(
        &self,
        tenant: Uuid,
        target: &str,
        outcome: &str,
        bytes_in: u64,
        bytes_out: u64,
        duration_micros: u64,
    ) {
        if target.is_empty() {
            return;
        }
        self.shared.open.with(tenant, |b| {
            let p = bounded(&mut b.proxy, target);
            match outcome {
                "proxy_denied" => p.denied += 1,
                "proxy_closed" | "proxy_closed_error" => {
                    if outcome == "proxy_closed_error" {
                        p.errors += 1;
                    }
                    p.bytes_in = p.bytes_in.saturating_add(bytes_in);
                    p.bytes_out = p.bytes_out.saturating_add(bytes_out);
                    if duration_micros > 0 {
                        p.tunnel.observe(duration_micros);
                    }
                }
                _ => p.requests += 1,
            }
        });
    }

    async fn write(&self, start: u64, open: &HashMap<Uuid, Bucket>) {
        let Ok(start_secs) = i64::try_from(start) else {
            return;
        };
        let prune = prunes(start);
        for (tenant, bucket) in open {
            let r = match serde_json::to_value(bucket) {
                Ok(data) => console::write_rollup(
                    &self.pool,
                    *tenant,
                    &self.node,
                    start_secs,
                    BUCKET_SECS as i32,
                    &data,
                )
                .await
                .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match r {
                Ok(()) => self.shared.written.fetch_add(1, Ordering::Relaxed),
                Err(e) => {
                    tracing::warn!(error = %e, "proxy metrics rollup dropped");
                    self.shared.dropped.fetch_add(1, Ordering::Relaxed)
                }
            };
            if prune {
                if let Err(e) =
                    console::downsample_tiers(&self.pool.patient(LONG_LIMIT), *tenant).await
                {
                    tracing::warn!(error = %e, "proxy metrics fold failed");
                }
            }
        }
    }
}
