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
//!
//! While the database is away, synchronous callers get an error and records
//! without a caller wait: the writer holds them, and the queue behind them, and
//! goes on trying. It says so through [`AuditWriter::is_up`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fw_metrics::{Counter, Histogram, LATENCY_BUCKETS};
use fw_store::{alerts, tenant_tx, PgPool, StoreError, Tx};
use sqlx::Row;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use uuid::Uuid;

use crate::notice::{self, Notices};
use crate::record::{now_micros, Record, Sealed, GENESIS};

/// Between two tries for records that wait for the database to return.
const RETRY: Duration = Duration::from_millis(500);
/// How often a writer without work checks whether the database is back.
const CHECK: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("the audit log is unavailable: {0}")]
    Unavailable(String),
    #[error("the audit log did not commit in time")]
    Timeout,
    #[error("the audit log did not say whether it committed: {0}")]
    Unknown(String),
}

impl AuditError {
    /// Whether the records can be in the log all the same, now or later.
    pub fn may_be_written(&self) -> bool {
        matches!(self, AuditError::Timeout | AuditError::Unknown(_))
    }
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
    /// The least time between two notices for the console's live view.
    pub notify_every: Duration,
}

impl WriterConfig {
    pub fn new(node: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            queue: 8192,
            max_batch: 256,
            linger: Duration::from_millis(20),
            sync_timeout: Duration::from_secs(5),
            notify_every: Duration::from_millis(250),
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

type SyncAck = oneshot::Sender<Result<(), AuditError>>;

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
    up: Arc<AtomicBool>,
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
            up: Arc::new(AtomicBool::new(true)),
        };
        let writer = Writer {
            notices: notice::spawn(pool.clone(), cfg.node.clone(), cfg.notify_every),
            pool,
            node: cfg.node.clone(),
            stats,
            up: w.up.clone(),
            waiting: None,
        };
        let handle = tokio::spawn(run(writer, cfg, rx));
        (w, handle)
    }

    /// False while records cannot be written because the database is away.
    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Relaxed)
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

/// The one task that appends to this node's chains.
struct Writer {
    pool: PgPool,
    node: String,
    notices: Notices,
    stats: Arc<AuditStats>,
    up: Arc<AtomicBool>,
    /// The tenant whose last commit failed because the database was away.
    waiting: Option<Uuid>,
}

/// The first and last number of an attempt whose `COMMIT` got no answer, and
/// the hash of the last. If that one is in the log, all of them are.
type Unsure = Option<(i64, i64, [u8; 32])>;

async fn run(mut w: Writer, cfg: WriterConfig, mut rx: mpsc::Receiver<Msg>) {
    let max = cfg.max_batch.max(1);
    let mut closed = false;
    while !closed {
        let first = match w.waiting {
            None => rx.recv().await,
            // Nobody sends calls to a gateway that is not ready, so it has to
            // find out by itself that it can write again.
            Some(tenant) => match tokio::time::timeout(CHECK, rx.recv()).await {
                Ok(m) => m,
                Err(_) => {
                    let _ = w.commit(tenant, &[], &mut None).await;
                    continue;
                }
            },
        };
        let Some(first) = first else {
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
        w.process(batch).await;
    }
    w.notices.finish().await;
}

impl Writer {
    async fn process(&mut self, batch: Vec<Msg>) {
        let mut by_tenant: BTreeMap<Uuid, Vec<(Record, Option<usize>)>> = BTreeMap::new();
        let mut syncs: Vec<(SyncAck, Option<AuditError>)> = Vec::new();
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
        // Records that wait for the database to return.
        let mut held: Vec<(Uuid, Vec<Record>, Unsure)> = Vec::new();
        for (tenant, items) in by_tenant {
            let (records, owners): (Vec<Record>, Vec<Option<usize>>) = items.into_iter().unzip();
            let started = Instant::now();
            let mut unsure = None;
            let Err(e) = self.commit_with_retry(tenant, &records, &mut unsure).await else {
                self.stats
                    .commit_seconds
                    .observe(started.elapsed().as_secs_f64());
                continue;
            };
            // Records nobody waits for are written when the database is back,
            // also those whose caller has given up: a caller that ran out of
            // time has queued a record that takes them back. A caller that is
            // still there is told, and refuses the call.
            let gone = |o: &Option<usize>| {
                o.and_then(|i| syncs.get(i))
                    .is_none_or(|(ack, _)| ack.is_closed())
            };
            let keep: Vec<Record> = match e.is_outage() {
                true => (records.iter().zip(&owners))
                    .filter(|(_, o)| gone(o))
                    .map(|(r, _)| r.clone())
                    .collect(),
                false => Vec::new(),
            };
            let lost = records.len() - keep.len();
            self.stats.failed.add(lost as u64);
            let error = e.to_string();
            tracing::error!(error, lost, waiting = keep.len(), "audit write failed");
            for idx in owners.into_iter().flatten() {
                if let Some(s) = syncs.get_mut(idx) {
                    s.1.get_or_insert_with(|| match unsure {
                        Some(_) => AuditError::Unknown(error.clone()),
                        None => AuditError::Unavailable(error.clone()),
                    });
                }
            }
            if !keep.is_empty() {
                held.push((tenant, keep, unsure));
            }
        }
        for (ack, err) in syncs {
            let _ = ack.send(match err {
                None => Ok(()),
                Some(e) => Err(e),
            });
        }
        for (tenant, records, mut unsure) in held {
            while let Err(e) = self.commit(tenant, &records, &mut unsure).await {
                if !e.is_outage() {
                    self.stats.failed.add(records.len() as u64);
                    tracing::error!(error = %e, lost = records.len(), "audit write failed");
                    break;
                }
                tokio::time::sleep(RETRY).await;
            }
        }
        if !flushes.is_empty() {
            self.notices.flush().await;
        }
        for f in flushes {
            let _ = f.send(());
        }
    }

    async fn commit_with_retry(
        &mut self,
        tenant: Uuid,
        records: &[Record],
        unsure: &mut Unsure,
    ) -> Result<(), StoreError> {
        for delay in [100u64, 400] {
            if self.commit(tenant, records, unsure).await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.commit(tenant, records, unsure).await
    }

    /// One try, and what follows from it. Without records it only finds out
    /// whether this chain can be written.
    async fn commit(
        &mut self,
        tenant: Uuid,
        records: &[Record],
        unsure: &mut Unsure,
    ) -> Result<(), StoreError> {
        let done = append(&self.pool, &self.node, tenant, records, unsure).await;
        match &done {
            Ok(range) => {
                if self.waiting.take().is_some() {
                    tracing::info!("audit records can be written again");
                }
                self.up.store(true, Ordering::Relaxed);
                if let Some((first, last)) = *range {
                    self.stats.written.add((last - first + 1) as u64);
                    self.notices.add(tenant, first, last);
                }
            }
            Err(e) if e.is_outage() => {
                self.waiting = Some(tenant);
                self.up.store(false, Ordering::Relaxed);
            }
            Err(_) => {}
        }
        done.map(|_| ())
    }
}

/// Records per statement. Postgres takes 65,535 values in one.
const ROWS: usize = 256;

/// One statement for many records: with a database on another machine, each
/// statement costs a round trip, and tool calls wait for all of them.
async fn insert(tx: &mut Tx, tenant: Uuid, sealed: &[(Sealed, [u8; 32])]) -> sqlx::Result<()> {
    for rows in sealed.chunks(ROWS) {
        let mut q = sqlx::QueryBuilder::new(
            "INSERT INTO decisions (
                tenant_id, node_id, seq, id, created_at, session_id, event_kind, facts, scores,
                rules_fired, verdict, bundle_hash, model_hash, latency_us, prev_hash, record_hash,
                principal_id, reason_code, reason, approval_id, stage_latency, preprocessing,
                client_ip) ",
        );
        q.push_values(rows, |mut b, (s, hash)| {
            let r = &s.record;
            b.push_bind(tenant)
                .push_bind(&s.node)
                .push_bind(s.seq)
                .push_bind(r.id)
                .push("fw_from_micros(")
                .push_bind_unseparated(s.created_us)
                .push_unseparated(")")
                .push_bind(&r.session_id)
                .push_bind(&r.event_kind)
                .push_bind(&r.facts)
                .push_bind(&r.scores)
                .push_bind(&r.rules_fired)
                .push_bind(&r.verdict)
                .push_bind(&r.bundle_hash)
                .push_bind(&r.model_hash)
                .push_bind(r.latency_us)
                .push_bind(s.prev_hash.to_vec())
                .push_bind(hash.to_vec())
                .push_bind(r.principal)
                .push_bind(&r.reason_code)
                .push_bind(&r.reason)
                .push_bind(r.approval_id)
                .push_bind(&r.stage_latency)
                .push_bind(&r.preprocessing)
                .push_bind(r.client.map(|i| i.to_string()))
                .push_unseparated("::inet");
        });
        // The text differs with the number of rows; one row is the common case.
        q.build()
            .persistent(rows.len() == 1)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Append `records` to the chain of `(tenant, node)` in one transaction, and
/// return the first and last number they got. `unsure` is about an earlier try
/// with (at least) the same records.
async fn append(
    pool: &PgPool,
    node: &str,
    tenant: Uuid,
    records: &[Record],
    unsure: &mut Unsure,
) -> Result<Option<(i64, i64)>, StoreError> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO audit_heads (tenant_id, node_id, seq, head_hash) VALUES ($1, $2, 0, $3)
         ON CONFLICT (tenant_id, node_id) DO NOTHING",
    )
    .bind(tenant)
    .bind(node)
    .bind(GENESIS.to_vec())
    .execute(&mut *tx)
    .await?;
    // The lock that serialises appenders.
    let head = sqlx::query(
        "SELECT seq, head_hash FROM audit_heads WHERE tenant_id = $1 AND node_id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(node)
    .fetch_one(&mut *tx)
    .await?;
    let mut seq: i64 = head.get("seq");
    let stored: Vec<u8> = head.get("head_hash");
    let mut prev: [u8; 32] = stored
        .try_into()
        .map_err(|_| StoreError::Other("the chain head is not a SHA-256 hash".into()))?;
    if let Some((first, last, hash)) = *unsure {
        // The lock is ours, so the earlier try is over, one way or the other.
        let arrived: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM decisions
              WHERE tenant_id = $1 AND node_id = $2 AND seq = $3 AND record_hash = $4)",
        )
        .bind(tenant)
        .bind(node)
        .bind(last)
        .bind(hash.to_vec())
        .fetch_one(&mut *tx)
        .await?;
        if arrived {
            // Committing (the lock is a write) also waits until the standbys
            // have everything up to here, if the database is set up that way.
            tx.commit().await?;
            *unsure = None;
            return Ok(Some((first, last)));
        }
        *unsure = None;
    }
    if records.is_empty() {
        tx.commit().await?;
        return Ok(None);
    }
    let created_us = now_micros();
    let mut fired: Vec<alerts::Match> = Vec::with_capacity(records.len());
    let mut sealed: Vec<(Sealed, [u8; 32])> = Vec::with_capacity(records.len());
    for rec in records {
        let mut record = rec.clone();
        record.sanitize();
        seq += 1;
        fired.push(alerts::Match {
            decision_id: record.id,
            verdict: record.verdict.clone(),
            code: record.reason_code.clone().unwrap_or_default(),
        });
        let next = Sealed {
            node: node.to_string(),
            seq,
            created_us,
            prev_hash: prev,
            record,
        };
        prev = next.hash();
        sealed.push((next, prev));
    }
    insert(&mut tx, tenant, &sealed).await?;
    sqlx::query(
        "UPDATE audit_heads SET seq = $3, head_hash = $4, updated_at = now()
          WHERE tenant_id = $1 AND node_id = $2",
    )
    .bind(tenant)
    .bind(node)
    .bind(seq)
    .bind(prev.to_vec())
    .execute(&mut *tx)
    .await?;
    // M7 alert rules run on the committed batch inside this transaction, so a
    // notification exists exactly when the decision it names does. The enqueue
    // is cheap; delivery is async in fw-notify. An enqueue error fails this
    // commit and the writer retries it, like any other storage failure.
    alerts::record_alerts(&mut tx, tenant, &fired).await?;
    // Until the answer is here, the records may be in the log or not.
    let first = seq - records.len() as i64 + 1;
    *unsure = Some((first, seq, prev));
    tx.commit().await?;
    *unsure = None;
    Ok(Some((first, seq)))
}

/// Postgres channel that says which decisions were committed. The payload is
/// `tenant|node|first_seq|last_seq`.
pub const NOTIFY_CHANNEL: &str = "fw_decisions";
