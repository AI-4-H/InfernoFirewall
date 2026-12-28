//! Asynchronous event recorder. The request path hands events to a bounded
//! channel; a background task writes them to `session_events` so recording
//! never adds database latency to a request. How much of the text is kept is
//! the tenant's choice (see [`crate::session_log`]) and is applied here, before
//! anything is written.
//!
//! In M1 recording is best effort (a full queue drops the event and counts it).
//! The durable, hash-chained audit write that gates consequential actions
//! arrives with M7.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fw_schema::Event;
use serde_json::Value;
use sqlx::Row;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::session_log::{self, Redact, Settings};
use crate::{tenant_tx, PgPool, Result, TtlCache};

/// How long a tenant's log settings are reused.
const SETTINGS_TTL: Duration = Duration::from_secs(5);
/// Events written in one transaction, at most.
const BATCH: usize = 128;
/// And the text in it, unless a single event has more.
const BATCH_BYTES: usize = 4 << 20;

#[derive(Debug, Default)]
pub struct RecorderStats {
    pub recorded: AtomicU64,
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
}

#[derive(Clone)]
pub struct EventRecorder {
    tx: mpsc::Sender<Event>,
    stats: Arc<RecorderStats>,
    close: Arc<tokio::sync::Notify>,
    redactor: Arc<OnceLock<Arc<dyn Redact>>>,
}

impl EventRecorder {
    /// Start the background writer. The task ends after it drains the queue
    /// once every `EventRecorder` clone is dropped or `close` is called; await
    /// the handle to flush. Long-lived holders of a clone (the gateway's own
    /// state) make `close` the way to stop it.
    pub fn spawn(pool: PgPool, queue: usize) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel::<Event>(queue);
        let stats = Arc::new(RecorderStats::default());
        let worker_stats = stats.clone();
        let close = Arc::new(tokio::sync::Notify::new());
        let worker_close = close.clone();
        let redactor: Arc<OnceLock<Arc<dyn Redact>>> = Arc::default();
        let worker_redactor = redactor.clone();
        let handle = tokio::spawn(async move {
            let settings: TtlCache<Uuid, Settings> = TtlCache::new(SETTINGS_TTL, 10_000);
            let mut events = Vec::with_capacity(BATCH);
            loop {
                tokio::select! {
                    n = rx.recv_many(&mut events, BATCH) => if n == 0 { break },
                    // Stop taking new events, then drain what is queued.
                    () = worker_close.notified() => {
                        rx.close();
                        continue;
                    }
                }
                let mut ready: BTreeMap<Uuid, (usize, Vec<(Event, String)>)> = BTreeMap::new();
                for ev in events.drain(..) {
                    let tenant = ev.meta().tenant.0;
                    let keep = keep(&pool, &settings, tenant).await;
                    let redactor = worker_redactor.get().map(AsRef::as_ref);
                    let payload = session_log::payload(&ev, keep, redactor).await;
                    let payload = payload.to_string();
                    let (bytes, batch) = ready.entry(tenant).or_default();
                    if *bytes + payload.len() > BATCH_BYTES && !batch.is_empty() {
                        record(&pool, tenant, batch, &worker_stats).await;
                        batch.clear();
                        *bytes = 0;
                    }
                    *bytes += payload.len();
                    batch.push((ev, payload));
                }
                for (tenant, (_, events)) in ready {
                    record(&pool, tenant, &events, &worker_stats).await;
                }
            }
        });
        (
            Self {
                tx,
                stats,
                close,
                redactor,
            },
            handle,
        )
    }

    /// What takes secrets out of the text of tenants that keep it redacted.
    /// Until it is set, those tenants' text is not kept. The first call counts.
    pub fn redact_with(&self, r: Arc<dyn Redact>) {
        let _ = self.redactor.set(r);
    }

    /// Queue an event without waiting. Never blocks the request path.
    pub fn record(&self, event: Event) {
        if self.tx.try_send(event).is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Stop accepting events and let the writer drain the queue and end. Events
    /// recorded afterwards are counted as dropped. Safe to call more than once.
    pub fn close(&self) {
        self.close.notify_one();
    }

    pub fn stats(&self) -> &RecorderStats {
        &self.stats
    }
}

/// How much of this tenant's text to keep. Not knowing means keeping none.
async fn keep(pool: &PgPool, cache: &TtlCache<Uuid, Settings>, tenant: Uuid) -> session_log::Keep {
    if let Some(s) = cache.get(&tenant) {
        return s.keep;
    }
    let s = session_log::settings(pool, tenant)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "session log settings unavailable; keeping no text");
            Settings::UNKNOWN
        });
    cache.put(tenant, s);
    s.keep
}

/// Write one tenant's events, and count what became of them.
async fn record(pool: &PgPool, tenant: Uuid, events: &[(Event, String)], stats: &RecorderStats) {
    let Err(e) = write_events(pool, tenant, events).await else {
        stats
            .recorded
            .fetch_add(events.len() as u64, Ordering::Relaxed);
        return;
    };
    if events.len() == 1 || e.is_outage() {
        stats
            .failed
            .fetch_add(events.len() as u64, Ordering::Relaxed);
        tracing::warn!(error = %e, events = events.len(), "failed to record events");
        return;
    }
    // One of them cannot be stored; the others can.
    for one in events.chunks(1) {
        Box::pin(record(pool, tenant, one, stats)).await;
    }
}

/// Insert events of one tenant, in their order, with the payload (JSON) to keep
/// for each. The numbers within a session are assigned in the same transaction, so
/// they have no gaps even with concurrent writers.
async fn write_events(pool: &PgPool, tenant: Uuid, events: &[(Event, String)]) -> Result<()> {
    // Sorted, so that two writers with the same sessions cannot block each other.
    let mut sessions: BTreeMap<&str, (Uuid, i64)> = BTreeMap::new();
    for (ev, _) in events {
        let m = ev.meta();
        sessions.entry(&m.session).or_insert((m.principal.0, 0)).1 += 1;
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "INSERT INTO sessions (tenant_id, id, principal_id, event_seq)
              SELECT $1, * FROM unnest($2::text[], $3::uuid[], $4::bigint[])
         ON CONFLICT (tenant_id, id)
           DO UPDATE SET event_seq = sessions.event_seq + excluded.event_seq, updated_at = now()
           RETURNING id, event_seq",
    )
    .bind(tenant)
    .bind(sessions.keys().copied().collect::<Vec<_>>())
    .bind(sessions.values().map(|s| s.0).collect::<Vec<_>>())
    .bind(sessions.values().map(|s| s.1).collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await?;
    let mut next: HashMap<String, i64> = rows
        .iter()
        .map(|r| {
            let id: String = r.get("id");
            let first = r.get::<i64, _>("event_seq") - sessions[id.as_str()].1 + 1;
            (id, first)
        })
        .collect();
    let (mut ids, mut seqs, mut kinds, mut sources, mut payloads) =
        (vec![], vec![], vec![], vec![], vec![]);
    for (ev, payload) in events {
        let id = ev.meta().session.as_str();
        let seq = next.entry(id.to_string()).or_insert(1);
        ids.push(id);
        seqs.push(*seq);
        *seq += 1;
        kinds.push(ev.kind().as_str());
        sources.push(
            serde_json::to_value(ev.source())?
                .as_str()
                .unwrap_or("unknown")
                .to_string(),
        );
        payloads.push(payload.as_str());
    }
    sqlx::query(
        "INSERT INTO session_events (tenant_id, session_id, seq, kind, source, payload)
              SELECT $1, id, seq, kind, source, payload::jsonb
                FROM unnest($2::text[], $3::bigint[], $4::text[], $5::text[], $6::text[])
                  AS e (id, seq, kind, source, payload)",
    )
    .bind(tenant)
    .bind(ids)
    .bind(seqs)
    .bind(kinds)
    .bind(sources)
    .bind(payloads)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The same for a single event.
pub async fn write_event(pool: &PgPool, ev: &Event, payload: &Value) -> Result<()> {
    let one = [(ev.clone(), payload.to_string())];
    write_events(pool, ev.meta().tenant.0, &one).await
}

impl From<serde_json::Error> for crate::StoreError {
    fn from(e: serde_json::Error) -> Self {
        crate::StoreError::Other(e.to_string())
    }
}
