//! Asynchronous event recorder. The request path hands events to a bounded
//! channel; a background task writes them to `session_events` so recording
//! never adds database latency to a request. How much of the text is kept is
//! the tenant's choice (see [`crate::session_log`]) and is applied here, before
//! anything is written.
//!
//! In M1 recording is best effort (a full queue drops the event and counts it).
//! The durable, hash-chained audit write that gates consequential actions
//! arrives with M7.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fw_schema::Event;
use serde_json::Value;
use sqlx::{PgPool, Row};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::session_log::{self, Redact, Settings};
use crate::{tenant_tx, Result, TtlCache};

/// How long a tenant's log settings are reused.
const SETTINGS_TTL: Duration = Duration::from_secs(5);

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
            loop {
                let ev = tokio::select! {
                    ev = rx.recv() => ev,
                    // Stop taking new events, then drain what is queued.
                    () = worker_close.notified() => {
                        rx.close();
                        rx.recv().await
                    }
                };
                let Some(ev) = ev else { break };
                let keep = keep(&pool, &settings, ev.meta().tenant.0).await;
                let redactor = worker_redactor.get().map(AsRef::as_ref);
                let payload = session_log::payload(&ev, keep, redactor).await;
                match write_event(&pool, &ev, &payload).await {
                    Ok(()) => {
                        worker_stats.recorded.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        worker_stats.failed.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(error = %e, "failed to record event");
                    }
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

/// Assign the next sequence number for the session and insert the event with
/// the payload to keep for it, in one transaction so numbering is gap-free
/// even with concurrent writers.
pub async fn write_event(pool: &PgPool, ev: &Event, payload: &Value) -> Result<()> {
    let meta = ev.meta();
    let mut tx = tenant_tx(pool, meta.tenant.0).await?;
    let row = sqlx::query(
        "INSERT INTO sessions (tenant_id, id, principal_id, event_seq)
              VALUES ($1, $2, $3, 1)
         ON CONFLICT (tenant_id, id)
           DO UPDATE SET event_seq = sessions.event_seq + 1, updated_at = now()
           RETURNING event_seq",
    )
    .bind(meta.tenant.0)
    .bind(&meta.session)
    .bind(meta.principal.0)
    .fetch_one(&mut *tx)
    .await?;
    let seq: i64 = row.get("event_seq");
    sqlx::query(
        "INSERT INTO session_events (tenant_id, session_id, seq, kind, source, payload)
              VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(meta.tenant.0)
    .bind(&meta.session)
    .bind(seq)
    .bind(ev.kind().as_str())
    .bind(
        serde_json::to_value(ev.source())?
            .as_str()
            .unwrap_or("unknown"),
    )
    .bind(payload)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

impl From<serde_json::Error> for crate::StoreError {
    fn from(e: serde_json::Error) -> Self {
        crate::StoreError::Other(e.to_string())
    }
}
