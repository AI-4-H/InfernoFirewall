//! Per-tenant export sinks (M15): the tenant's whole audit chain, every node's,
//! shipped to destinations the tenant configures, filtered and formatted per
//! sink. A sink ships one source: the decision chain (the default) or the
//! usage ledger (M16); the same lease and at-least-once cursors carry both,
//! and only the chain source ships checkpoints.
//!
//! Asynchronous by construction: nothing here runs on a request. Each gateway
//! node runs a worker that looks for (tenant, sink, node) ranges not yet
//! delivered, takes a lease on one in Postgres, sends a batch, and moves that
//! cursor only after the destination acknowledged. Two nodes never send the
//! same range at once; a node that dies drops its lease and another carries on
//! (so chains of nodes that are gone, and the CLI's chain, are shipped too). A
//! failure backs off that one cursor, shared by every node; other sinks keep
//! going. Delivery is at least once and every event carries (tenant, node,
//! seq), which OpenSearch ids and object names use so a resend overwrites.

pub mod dest;
pub mod format;
mod s3;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fw_metrics::Counters;
use fw_store::exports::{self, SinkForExport, Work};
use fw_store::secrets::MasterKey;
use fw_store::{tenant_tx, PgPool};
use serde_json::{json, Value};
use sqlx::Row;

use crate::export::{export_json, usage_json};
use crate::rows::{from_row, COLUMNS};
pub use dest::{check_format, Batch, Destination, Kind};
pub use format::{class_of, native, Filter, CLASSES};

#[derive(Clone)]
pub struct SinkWorkerConfig {
    /// Who holds leases: this node's id.
    pub holder: String,
    pub poll: Duration,
    /// Records read per batch (before filtering).
    pub batch: i64,
    pub lease_secs: i64,
    pub max_backoff_secs: i64,
    pub timeout: Duration,
    pub allow_http: bool,
    /// The operator's `FW_UPSTREAM_DENY_PRIVATE`: applied to sinks when
    /// connecting, not only when the sink was saved.
    pub deny_private: bool,
    pub master_key: Option<MasterKey>,
}

impl SinkWorkerConfig {
    pub fn new(holder: impl Into<String>) -> Self {
        Self {
            holder: holder.into(),
            poll: Duration::from_secs(1),
            batch: 500,
            lease_secs: 60,
            max_backoff_secs: 300,
            timeout: Duration::from_secs(15),
            allow_http: false,
            deny_private: false,
            master_key: None,
        }
    }
}

/// Counts by sink kind (bounded: the kinds are fixed, names are tenant data).
pub struct SinkStats {
    pub sent: Counters,
    pub failures: Counters,
}

impl Default for SinkStats {
    fn default() -> Self {
        Self {
            sent: Counters::new(&["kind"]),
            failures: Counters::new(&["kind"]),
        }
    }
}

/// A destination built from a sink's settings, kept while they do not change.
struct Cached {
    fingerprint: String,
    dest: Arc<Destination>,
    filter: Filter,
}

struct Worker {
    pool: PgPool,
    cfg: SinkWorkerConfig,
    stats: Arc<SinkStats>,
    busy: Mutex<HashSet<Work>>,
    dests: Mutex<HashMap<uuid::Uuid, Arc<Cached>>>,
}

/// Start this node's export worker. Cheap when no tenant has a sink.
pub fn spawn_sink_exporter(
    pool: PgPool,
    cfg: SinkWorkerConfig,
) -> (tokio::task::JoinHandle<()>, Arc<SinkStats>) {
    let stats = Arc::new(SinkStats::default());
    let w = Arc::new(Worker {
        pool,
        cfg,
        stats: stats.clone(),
        busy: Mutex::new(HashSet::new()),
        dests: Mutex::new(HashMap::new()),
    });
    let h = tokio::spawn(async move {
        loop {
            match exports::pending_work(&w.pool).await {
                Ok(work) => {
                    for item in work {
                        let fresh = w
                            .busy
                            .lock()
                            .map(|mut b| b.insert(item.clone()))
                            .unwrap_or(false);
                        if fresh {
                            let w = w.clone();
                            tokio::spawn(async move {
                                w.process(&item).await;
                                if let Ok(mut b) = w.busy.lock() {
                                    b.remove(&item);
                                }
                            });
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "could not list export work"),
            }
            tokio::time::sleep(w.cfg.poll).await;
        }
    });
    (h, stats)
}

fn fingerprint(s: &SinkForExport) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(s.kind.as_bytes());
    h.update(s.config.to_string().as_bytes());
    h.update(s.filter.to_string().as_bytes());
    h.update(s.format.as_bytes());
    h.update(s.secret.as_deref().unwrap_or("\0none").as_bytes());
    hex::encode(h.finalize())
}

/// Build what is needed to send to a sink.
pub fn destination(
    s: &SinkForExport,
    allow_http: bool,
    deny_private: bool,
    timeout: Duration,
) -> Result<(Destination, Filter), String> {
    let kind = Kind::parse(&s.kind, &s.config, allow_http)?;
    check_format(&s.kind, &s.format)?;
    let filter = Filter::parse(&s.filter)?;
    Ok((
        Destination::new(kind, &s.format, s.secret.clone(), timeout, deny_private)?,
        filter,
    ))
}

impl Worker {
    fn cached(&self, s: &SinkForExport) -> Result<Arc<Cached>, String> {
        let fp = fingerprint(s);
        if let Some(c) = self.dests.lock().ok().and_then(|m| m.get(&s.id).cloned()) {
            if c.fingerprint == fp {
                return Ok(c);
            }
        }
        let (dest, filter) = destination(
            s,
            self.cfg.allow_http,
            self.cfg.deny_private,
            self.cfg.timeout,
        )?;
        let c = Arc::new(Cached {
            fingerprint: fp,
            dest: Arc::new(dest),
            filter,
        });
        if let Ok(mut m) = self.dests.lock() {
            m.insert(s.id, c.clone());
        }
        Ok(c)
    }

    async fn process(&self, w: &Work) {
        let holder = &self.cfg.holder;
        let mut last = match exports::lease(&self.pool, w, holder, self.cfg.lease_secs).await {
            Ok(Some(l)) => l,
            Ok(None) => return, // someone else has it, or it is backing off
            Err(e) => {
                tracing::warn!(error = %e, "export lease failed");
                return;
            }
        };
        let sink = match exports::load_for_export(
            &self.pool,
            w.tenant,
            w.sink,
            self.cfg.master_key.as_ref(),
        )
        .await
        {
            Ok(Some(s)) => s,
            Ok(None) => {
                let _ = exports::release(&self.pool, w, holder).await;
                return;
            }
            Err(e) => {
                let _ = exports::failed(
                    &self.pool,
                    w,
                    holder,
                    &e.to_string(),
                    self.cfg.max_backoff_secs,
                )
                .await;
                return;
            }
        };
        let cached = match self.cached(&sink) {
            Ok(c) => c,
            Err(e) => {
                let _ = exports::failed(&self.pool, w, holder, &e, self.cfg.max_backoff_secs).await;
                return;
            }
        };
        // Stay well inside the lease; the next round picks up the rest.
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs((self.cfg.lease_secs / 2).max(1) as u64);
        while tokio::time::Instant::now() < deadline {
            // A retry resends exactly the range the first attempt stored,
            // never a longer one: object storage overwrites the same object
            // instead of writing a second one after new records arrived.
            let (first, top, rows) = match exports::stored_range(&self.pool, w, holder).await {
                Ok(Some((f, l))) => match read_range(&self.pool, w, f, l).await {
                    Ok(r) => (f, l, r),
                    Err(e) => {
                        let _ =
                            exports::failed(&self.pool, w, holder, &e, self.cfg.max_backoff_secs)
                                .await;
                        return;
                    }
                },
                Ok(None) => {
                    let rows = match read_after(&self.pool, w, last, self.cfg.batch).await {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = exports::failed(
                                &self.pool,
                                w,
                                holder,
                                &e,
                                self.cfg.max_backoff_secs,
                            )
                            .await;
                            return;
                        }
                    };
                    let Some(top) = rows.last().map(|(seq, _, _)| *seq) else {
                        break;
                    };
                    let first = rows.first().map_or(top, |(seq, _, _)| *seq);
                    (first, top, rows)
                }
                Err(e) => {
                    let _ = exports::failed(
                        &self.pool,
                        w,
                        holder,
                        &e.to_string(),
                        self.cfg.max_backoff_secs,
                    )
                    .await;
                    return;
                }
            };
            let events: Vec<Value> = rows
                .iter()
                .filter(|(_, created_us, ev)| {
                    sink.start_at_us.is_none_or(|s| *created_us >= s) && cached.filter.matches(ev)
                })
                .map(|(_, _, ev)| ev.clone())
                .collect();
            // Store the range before sending, so a failure leaves exactly this
            // range in flight for the retry.
            let (first, top) = match exports::in_flight(&self.pool, w, holder, first, top).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = exports::failed(
                        &self.pool,
                        w,
                        holder,
                        &e.to_string(),
                        self.cfg.max_backoff_secs,
                    )
                    .await;
                    return;
                }
            };
            let batch = Batch {
                tenant: w.tenant,
                node: &w.node,
                events: &events,
                first_seq: first,
                last_seq: top,
                checkpoint: false,
            };
            if let Err(e) = cached.dest.send(&batch).await {
                self.stats.failures.inc(&[&sink.kind]);
                tracing::warn!(sink = %sink.name, kind = %sink.kind, error = %fw_core::logsafe::clean(&e), "export to sink failed");
                let _ = exports::failed(&self.pool, w, holder, &e, self.cfg.max_backoff_secs).await;
                return;
            }
            self.stats.sent.add(&[&sink.kind], events.len() as u64);
            match exports::advance(&self.pool, w, holder, top, events.len() as i64).await {
                Ok(true) => last = top,
                // The lease was lost; whoever has it now resends from the cursor.
                Ok(false) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "could not move export cursor; the batch will be resent");
                    return;
                }
            }
        }
        // Checkpoints are the chain's own evidence, so only a decisions sink
        // ships them; a usage sink sends rows.
        if sink.source == "usage" {
            let _ = exports::release(&self.pool, w, holder).await;
            return;
        }
        // A checkpoint is the chain's own evidence: ship the new signed ones as
        // `system` events to sinks whose filter takes that class, remembering
        // how far we got, so a copy of a head exists somewhere the database
        // operator cannot edit.
        let mut cp_from = match exports::cursor_checkpoint(&self.pool, w).await {
            Ok(c) => c,
            Err(_) => return,
        };
        while tokio::time::Instant::now() < deadline {
            let cps = match exports::checkpoints_after(&self.pool, w, cp_from, self.cfg.batch).await
            {
                Ok(c) => c,
                Err(e) => {
                    let _ = exports::failed(
                        &self.pool,
                        w,
                        holder,
                        &e.to_string(),
                        self.cfg.max_backoff_secs,
                    )
                    .await;
                    return;
                }
            };
            if cps.is_empty() {
                break;
            }
            for (seq, created_us, head, sig, key_id) in cps {
                let ev = native(json!({
                    "v": 1, "tenant": w.tenant, "node": w.node, "seq": seq,
                    "id": uuid::Uuid::new_v4(), "time": crate::rfc3339(created_us),
                    "session": null, "principal": null,
                    "event_kind": "checkpoint_shipped",
                    "verdict": "allow", "reason_code": null,
                    "reason": format!("signed checkpoint at seq {seq}"),
                    "rules_fired": [], "scores": {},
                    "facts": {"checkpoint": true, "head_hash": head, "signature": sig, "key_id": key_id},
                }));
                if cached.filter.matches(&ev) {
                    if let Err(e) = cached
                        .dest
                        .send(&Batch {
                            tenant: w.tenant,
                            node: &w.node,
                            events: &[ev],
                            first_seq: seq,
                            last_seq: seq,
                            checkpoint: true,
                        })
                        .await
                    {
                        self.stats.failures.inc(&[&sink.kind]);
                        tracing::warn!(sink = %sink.name, kind = %sink.kind, error = %fw_core::logsafe::clean(&e), "checkpoint export failed");
                        let _ =
                            exports::failed(&self.pool, w, holder, &e, self.cfg.max_backoff_secs)
                                .await;
                        return;
                    }
                    self.stats.sent.add(&[&sink.kind], 1);
                }
                match exports::advance_checkpoint(&self.pool, w, holder, seq).await {
                    Ok(true) => cp_from = seq,
                    Ok(false) => return,
                    Err(e) => {
                        tracing::warn!(error = %e, "could not move checkpoint cursor");
                        return;
                    }
                }
            }
        }
        let _ = exports::release(&self.pool, w, holder).await;
    }
}

const USAGE_COLUMNS: &str = "id AS seq,
    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us,
    path, principal_id::text AS principal, api_key_id::text AS api_key,
    session_id::text AS session, host(client_ip) AS client_ip,
    model, provider, upstream, trust, mcp_server, tool, outcome, answered,
    ttfb_ms, duration_ms, bytes_in, bytes_out, tokens_in, tokens_out, tokens_cached,
    tokens_cache_write, tokens_reasoning, usage_source, cost::float8 AS cost,
    key_tags, client_tags";

/// The records inside a stored range, as (seq, created_us, native event): a
/// retry reads exactly the range the first attempt read, not what has arrived
/// since.
async fn read_range(
    pool: &PgPool,
    w: &Work,
    first: i64,
    last: i64,
) -> Result<Vec<(i64, i64, Value)>, String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut tx = tenant_tx(pool, w.tenant).await.map_err(|e| e.to_string())?;
    if w.source == "usage" {
        let rows = sqlx::query(&format!(
            "SELECT {USAGE_COLUMNS} FROM usage_events WHERE tenant_id = $1 AND node_id = $2
              AND id >= $3 AND id <= $4 ORDER BY id"
        ))
        .bind(w.tenant)
        .bind(&w.node)
        .bind(first)
        .bind(last)
        .fetch_all(&mut *tx)
        .await
        .map_err(e)?;
        tx.commit().await.map_err(e)?;
        return rows
            .iter()
            .map(|r| {
                let seq: i64 = r.get("seq");
                let us: i64 = r.get("created_us");
                Ok((seq, us, usage_json(w.tenant, &w.node, seq, us, r)))
            })
            .collect();
    }
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM decisions WHERE tenant_id = $1 AND node_id = $2
          AND seq >= $3 AND seq <= $4 ORDER BY seq"
    ))
    .bind(w.tenant)
    .bind(&w.node)
    .bind(first)
    .bind(last)
    .fetch_all(&mut *tx)
    .await
    .map_err(e)?;
    tx.commit().await.map_err(e)?;
    rows.iter()
        .map(|r| {
            let st = from_row(r).map_err(e)?;
            Ok((st.seq(), st.sealed.created_us, export_json(&st)))
        })
        .collect()
}

/// Records after `seq` on one chain, as (seq, created_us, native event).
async fn read_after(
    pool: &PgPool,
    w: &Work,
    seq: i64,
    limit: i64,
) -> Result<Vec<(i64, i64, Value)>, String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut tx = tenant_tx(pool, w.tenant).await.map_err(|e| e.to_string())?;
    if w.source == "usage" {
        let rows = sqlx::query(&format!(
            "SELECT {USAGE_COLUMNS} FROM usage_events WHERE tenant_id = $1 AND node_id = $2 AND id > $3
              ORDER BY id LIMIT $4"
        ))
        .bind(w.tenant)
        .bind(&w.node)
        .bind(seq)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(e)?;
        tx.commit().await.map_err(e)?;
        return rows
            .iter()
            .map(|r| {
                let seq: i64 = r.get("seq");
                let us: i64 = r.get("created_us");
                Ok((seq, us, usage_json(w.tenant, &w.node, seq, us, r)))
            })
            .collect();
    }
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM decisions WHERE tenant_id = $1 AND node_id = $2 AND seq > $3
          ORDER BY seq LIMIT $4"
    ))
    .bind(w.tenant)
    .bind(&w.node)
    .bind(seq)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await
    .map_err(e)?;
    tx.commit().await.map_err(e)?;
    rows.iter()
        .map(|r| {
            let st = from_row(r).map_err(e)?;
            Ok((st.seq(), st.sealed.created_us, export_json(&st)))
        })
        .collect()
}

/// Send one synthetic event to a sink so its settings and credential can be
/// checked from the CLI or the console. It is marked `"test": true` and uses
/// sequence 0, which no real record has.
pub async fn send_test(
    s: &SinkForExport,
    tenant: uuid::Uuid,
    node: &str,
    allow_http: bool,
    deny_private: bool,
) -> Result<(), String> {
    let (dest, _) = destination(s, allow_http, deny_private, Duration::from_secs(10))?;
    let ev = json!({
        "v": 1, "test": true, "tenant": tenant, "node": format!("{node}-{}", s.name), "seq": 0,
        "id": uuid::Uuid::new_v4(), "time": crate::rfc3339(crate::now_micros()),
        "session": "fw-export-test", "principal": null, "event_kind": "export_test",
        "verdict": "allow", "reason_code": null, "reason": "test event from fw export test",
        "rules_fired": [], "facts": {}, "scores": {},
    });
    // The node names the sink, so two sinks sharing one index or bucket do
    // not overwrite each other's test event (ids and object names use node and seq).
    let node = format!("{node}-{}", s.name);
    dest.send(&Batch {
        tenant,
        node: &node,
        events: &[ev],
        first_seq: 0,
        last_seq: 0,
        checkpoint: false,
    })
    .await
}
