//! The audit writer: a group-commit appender for the hash chain.
//!
//! Every gateway process owns one writer for its node ID. Requests hand it
//! records over a bounded queue; a single task turns them into chain links.
//! Appending locks the chain head row (`audit_heads`) inside the transaction,
//! so even two processes that share a node ID cannot fork a chain.
//!
//! Two ways in:
//!
//! * [`AuditWriter::append`] is fire-and-forget and batched. A full queue
//!   drops the record (and counts it), so ordinary events never add database
//!   latency to a request. A crash can lose records still in the queue.
//! * [`AuditWriter::append_sync`] returns only after the records are committed.
//!   The gateway uses it before it lets a consequential tool call through, and
//!   denies the call when it fails.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fw_metrics::{Counter, Histogram, LATENCY_BUCKETS};
use fw_store::{alerts, tenant_tx, PgPool};
use sqlx::Row;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use uuid::Uuid;

use crate::record::{now_micros, Record, Sealed, GENESIS};

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("the audit log is unavailable: {0}")]
    Unavailable(String),
    #[error("the audit log did not commit in time")]
    Timeout,
}

#[derive(Debug, Clone)]
pub struct WriterConfig {
    /// This process's chain name. Give every gateway process its own.
    pub node: String,
    pub queue: usize,
    pub max_batch: usize,
    /// How long an idle batch waits for company before it is written.
    pub linger: Duration,
    /// How long a synchronous append may take before the caller gives up.
    pub sync_timeout: Duration,
}

impl WriterConfig {
    pub fn new(node: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            queue: 8192,
            max_batch: 256,
            linger: Duration::from_millis(20),
            sync_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug)]
pub struct AuditStats {
    /// Records committed to the chain.
    pub written: Counter,
    /// Records dropped because the queue was full.
    pub dropped: Counter,
    /// Records lost because the database refused them.
    pub failed: Counter,
    pub sync_ok: Counter,
    pub sync_failed: Counter,
    /// Database time per committed batch.
    pub commit_seconds: Histogram,
    /// Time a synchronous caller waited.
    pub sync_wait_seconds: Histogram,
}

impl Default for AuditStats {
    fn default() -> Self {
        Self {
            written: Counter::default(),
            dropped: Counter::default(),
            failed: Counter::default(),
            sync_ok: Counter::default(),
            sync_failed: Counter::default(),
            commit_seconds: Histogram::new(LATENCY_BUCKETS),
            sync_wait_seconds: Histogram::new(LATENCY_BUCKETS),
        }
    }
}

type SyncAck = oneshot::Sender<Result<(), String>>;

enum Msg {
    Async(Box<Record>),
    Sync(Vec<Record>, SyncAck),
    Flush(oneshot::Sender<()>),
}

impl Msg {
    fn urgent(&self) -> bool {
        !matches!(self, Msg::Async(_))
    }
}

static OBSERVER: OnceLock<fn(&Record)> = OnceLock::new();

/// Have `f` called with every record this process appends, as it is handed
/// to the writer (before it is durable), on the caller's task. This is how
/// traces see decisions without the log depending on a tracing library. The
/// first call wins; later ones are ignored.
pub fn set_observer(f: fn(&Record)) {
    let _ = OBSERVER.set(f);
}

fn observe(r: &Record) {
    if let Some(f) = OBSERVER.get() {
        f(r);
    }
}

#[derive(Clone)]
pub struct AuditWriter {
    tx: mpsc::Sender<Msg>,
    stats: Arc<AuditStats>,
    node: Arc<str>,
    sync_timeout: Duration,
}

impl AuditWriter {
    /// Start the writer task. Dropping every clone ends it after the queue drains.
    pub fn spawn(pool: PgPool, cfg: WriterConfig) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(cfg.queue.max(1));
        let stats = Arc::new(AuditStats::default());
        let w = Self {
            tx,
            stats: stats.clone(),
            node: Arc::from(cfg.node.as_str()),
            sync_timeout: cfg.sync_timeout,
        };
        let handle = tokio::spawn(run(pool, cfg, rx, stats));
        (w, handle)
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    pub fn stats(&self) -> &AuditStats {
        &self.stats
    }

    /// Records waiting to be written.
    pub fn queue_depth(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }

    /// Queue a record without waiting. Returns false when it was dropped.
    pub fn append(&self, record: Record) -> bool {
        observe(&record);
        match self.tx.try_send(Msg::Async(Box::new(record))) {
            Ok(()) => true,
            Err(_) => {
                self.stats.dropped.inc();
                false
            }
        }
    }

    /// Commit these records (in order) and return only once they are durable.
    pub async fn append_sync(&self, records: Vec<Record>) -> Result<(), AuditError> {
        if records.is_empty() {
            return Ok(());
        }
        records.iter().for_each(observe);
        let started = Instant::now();
        let (ack, done) = oneshot::channel();
        let wait = async {
            self.tx
                .send(Msg::Sync(records, ack))
                .await
                .map_err(|_| AuditError::Unavailable("the writer has stopped".into()))?;
            done.await
                .map_err(|_| AuditError::Unavailable("the writer has stopped".into()))?
                .map_err(AuditError::Unavailable)
        };
        let out = match tokio::time::timeout(self.sync_timeout, wait).await {
            Ok(r) => r,
            Err(_) => Err(AuditError::Timeout),
        };
        self.stats
            .sync_wait_seconds
            .observe(started.elapsed().as_secs_f64());
        match &out {
            Ok(()) => self.stats.sync_ok.inc(),
            Err(_) => self.stats.sync_failed.inc(),
        }
        out
    }

    /// Wait until everything queued before this call has been written.
    pub async fn flush(&self) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(Msg::Flush(ack)).await.is_ok() {
            let _ = done.await;
        }
    }
}

async fn run(pool: PgPool, cfg: WriterConfig, mut rx: mpsc::Receiver<Msg>, stats: Arc<AuditStats>) {
    let max = cfg.max_batch.max(1);
    let mut closed = false;
    while !closed {
        let Some(first) = rx.recv().await else {
            break;
        };
        let mut urgent = first.urgent();
        let mut batch = vec![first];
        let deadline = Instant::now() + cfg.linger;
        while batch.len() < max && !urgent {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(m)) => {
                    urgent |= m.urgent();
                    batch.push(m);
                }
                Ok(None) => {
                    closed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        while batch.len() < max {
            match rx.try_recv() {
                Ok(m) => batch.push(m),
                Err(_) => break,
            }
        }
        process(&pool, &cfg.node, batch, &stats).await;
    }
}

async fn process(pool: &PgPool, node: &str, batch: Vec<Msg>, stats: &AuditStats) {
    let mut by_tenant: BTreeMap<Uuid, Vec<(Record, Option<usize>)>> = BTreeMap::new();
    let mut syncs: Vec<(SyncAck, Option<String>)> = Vec::new();
    let mut flushes = Vec::new();
    for m in batch {
        match m {
            Msg::Async(r) => by_tenant.entry(r.tenant).or_default().push((*r, None)),
            Msg::Sync(rs, ack) => {
                let idx = syncs.len();
                syncs.push((ack, None));
                for r in rs {
                    by_tenant.entry(r.tenant).or_default().push((r, Some(idx)));
                }
            }
            Msg::Flush(ack) => flushes.push(ack),
        }
    }
    for (tenant, items) in by_tenant {
        let (records, owners): (Vec<Record>, Vec<Option<usize>>) = items.into_iter().unzip();
        let n = records.len() as u64;
        let started = Instant::now();
        match commit_with_retry(pool, node, tenant, records).await {
            Ok(()) => {
                stats.written.add(n);
                stats
                    .commit_seconds
                    .observe(started.elapsed().as_secs_f64());
            }
            Err(e) => {
                stats.failed.add(n);
                tracing::error!(error = %e, records = n, "audit write failed");
                for idx in owners.into_iter().flatten() {
                    if let Some(s) = syncs.get_mut(idx) {
                        s.1.get_or_insert_with(|| e.clone());
                    }
                }
            }
        }
    }
    for (ack, err) in syncs {
        let _ = ack.send(match err {
            None => Ok(()),
            Some(e) => Err(e),
        });
    }
    for f in flushes {
        let _ = f.send(());
    }
}

async fn commit_with_retry(
    pool: &PgPool,
    node: &str,
    tenant: Uuid,
    records: Vec<Record>,
) -> Result<(), String> {
    let mut last = String::new();
    for delay in [0u64, 100, 400] {
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        // The transaction is atomic, so a retry can never double-append.
        match commit(pool, node, tenant, &records).await {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last)
}

const INSERT: &str = "INSERT INTO decisions (
        tenant_id, node_id, seq, id, created_at, session_id, event_kind, facts, scores,
        rules_fired, verdict, bundle_hash, model_hash, latency_us, prev_hash, record_hash,
        principal_id, reason_code, reason, approval_id, stage_latency, preprocessing, client_ip)
    VALUES ($1, $2, $3, $4,
        fw_from_micros($5),
        $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23::inet)";

/// Append `records` to the chain of `(tenant, node)` in one transaction.
async fn commit(pool: &PgPool, node: &str, tenant: Uuid, records: &[Record]) -> Result<(), String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut tx = tenant_tx(pool, tenant).await.map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO audit_heads (tenant_id, node_id, seq, head_hash) VALUES ($1, $2, 0, $3)
         ON CONFLICT (tenant_id, node_id) DO NOTHING",
    )
    .bind(tenant)
    .bind(node)
    .bind(GENESIS.to_vec())
    .execute(&mut *tx)
    .await
    .map_err(e)?;
    // The lock that serialises appenders.
    let head = sqlx::query(
        "SELECT seq, head_hash FROM audit_heads WHERE tenant_id = $1 AND node_id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(node)
    .fetch_one(&mut *tx)
    .await
    .map_err(e)?;
    let mut seq: i64 = head.get("seq");
    let stored: Vec<u8> = head.get("head_hash");
    let mut prev: [u8; 32] = stored
        .try_into()
        .map_err(|_| "the chain head is not a SHA-256 hash".to_string())?;
    let created_us = now_micros();
    let mut fired: Vec<alerts::Match> = Vec::new();
    for rec in records {
        let mut record = rec.clone();
        record.sanitize();
        seq += 1;
        let sealed = Sealed {
            node: node.to_string(),
            seq,
            created_us,
            prev_hash: prev,
            record,
        };
        let hash = sealed.hash();
        let r = &sealed.record;
        fired.push(alerts::Match {
            decision_id: r.id,
            verdict: r.verdict.clone(),
            code: r.reason_code.clone().unwrap_or_default(),
        });
        sqlx::query(INSERT)
            .bind(tenant)
            .bind(node)
            .bind(seq)
            .bind(r.id)
            .bind(created_us)
            .bind(&r.session_id)
            .bind(&r.event_kind)
            .bind(&r.facts)
            .bind(&r.scores)
            .bind(&r.rules_fired)
            .bind(&r.verdict)
            .bind(&r.bundle_hash)
            .bind(&r.model_hash)
            .bind(r.latency_us)
            .bind(prev.to_vec())
            .bind(hash.to_vec())
            .bind(r.principal)
            .bind(&r.reason_code)
            .bind(&r.reason)
            .bind(r.approval_id)
            .bind(&r.stage_latency)
            .bind(&r.preprocessing)
            .bind(r.client.map(|i| i.to_string()))
            .execute(&mut *tx)
            .await
            .map_err(e)?;
        prev = hash;
    }
    sqlx::query(
        "UPDATE audit_heads SET seq = $3, head_hash = $4, updated_at = now()
          WHERE tenant_id = $1 AND node_id = $2",
    )
    .bind(tenant)
    .bind(node)
    .bind(seq)
    .bind(prev.to_vec())
    .execute(&mut *tx)
    .await
    .map_err(e)?;
    // M7 alert rules run on the committed batch inside this transaction, so a
    // notification exists exactly when the decision it names does. The enqueue
    // is cheap; delivery is async in fw-notify. An enqueue error fails this
    // commit and the writer retries it, like any other storage failure.
    alerts::record_alerts(&mut tx, tenant, &fired)
        .await
        .map_err(e)?;
    // One notice per committed batch, inside the transaction so it is only
    // delivered if the batch is. The console's live view listens for it and
    // reads the rows; the payload is only where to look.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(format!(
            "{tenant}|{node}|{}|{seq}",
            seq - records.len() as i64 + 1
        ))
        .execute(&mut *tx)
        .await
        .map_err(e)?;
    tx.commit().await.map_err(e)?;
    Ok(())
}

/// Postgres channel notified after each committed batch of decisions. The
/// payload is `tenant|node|first_seq|last_seq`.
pub const NOTIFY_CHANNEL: &str = "fw_decisions";
