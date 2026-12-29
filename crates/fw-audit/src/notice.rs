//! Tells the console's live view which records were committed.
//!
//! Postgres lets only one transaction that sends a notification finish at a
//! time, in the whole server, and holds the others until the standbys have
//! confirmed it. So the notices do not travel in the audit commits: they are
//! merged and sent after them, a few times a second. A lost notice costs
//! nothing but a moment's delay on a screen; the records are in the log.

use std::collections::BTreeMap;
use std::time::Duration;

use fw_store::PgPool;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, timeout_at, Instant};
use uuid::Uuid;

use crate::writer::NOTIFY_CHANNEL;

/// How long a stopping process waits for the last notices.
const LAST: Duration = Duration::from_secs(2);

enum Note {
    Committed {
        tenant: Uuid,
        first: i64,
        last: i64,
    },
    /// Do not wait any longer with what is there.
    Flush(oneshot::Sender<()>),
}

pub(crate) struct Notices {
    tx: Option<mpsc::UnboundedSender<Note>>,
    task: tokio::task::JoinHandle<()>,
}

pub(crate) fn spawn(pool: PgPool, node: String, every: Duration) -> Notices {
    let (tx, rx) = mpsc::unbounded_channel();
    Notices {
        tx: Some(tx),
        task: tokio::spawn(run(pool, node, every, rx)),
    }
}

impl Notices {
    pub(crate) fn add(&self, tenant: Uuid, first: i64, last: i64) {
        self.send(Note::Committed {
            tenant,
            first,
            last,
        });
    }

    pub(crate) async fn flush(&self) {
        let (ack, done) = oneshot::channel();
        self.send(Note::Flush(ack));
        let _ = timeout(LAST, done).await;
    }

    /// Send what is left, and stop.
    pub(crate) async fn finish(&mut self) {
        self.tx = None;
        let _ = timeout(LAST, &mut self.task).await;
    }

    fn send(&self, n: Note) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(n);
        }
    }
}

/// The first and last record of each tenant that nobody has been told about.
/// All are from one chain per tenant, so a range has no holes.
type Ranges = BTreeMap<Uuid, (i64, i64)>;

fn merge(ranges: &mut Ranges, tenant: Uuid, first: i64, last: i64) {
    let r = ranges.entry(tenant).or_insert((first, last));
    *r = (r.0.min(first), r.1.max(last));
}

async fn run(pool: PgPool, node: String, every: Duration, mut rx: mpsc::UnboundedReceiver<Note>) {
    let mut ranges = Ranges::new();
    let mut asked: Vec<oneshot::Sender<()>> = Vec::new();
    let mut next = Instant::now();
    let mut open = true;
    while open {
        // Collect until it is time to send, or somebody asks for it.
        loop {
            let note = match ranges.is_empty() {
                true => rx.recv().await,
                false => match timeout_at(next, rx.recv()).await {
                    Ok(n) => n,
                    Err(_) => break,
                },
            };
            match note {
                Some(Note::Committed {
                    tenant,
                    first,
                    last,
                }) => merge(&mut ranges, tenant, first, last),
                Some(Note::Flush(ack)) => {
                    asked.push(ack);
                    break;
                }
                None => {
                    open = false;
                    break;
                }
            }
        }
        if !ranges.is_empty() {
            match send(&pool, &node, &ranges).await {
                Ok(()) => ranges.clear(),
                // Kept for the next time.
                Err(e) => tracing::debug!(error = %e, "live view notice not sent"),
            }
            next = Instant::now() + every;
        }
        for ack in asked.drain(..) {
            let _ = ack.send(());
        }
    }
}

async fn send(pool: &PgPool, node: &str, ranges: &Ranges) -> sqlx::Result<()> {
    let payloads: Vec<String> = ranges
        .iter()
        .map(|(tenant, (first, last))| format!("{tenant}|{node}|{first}|{last}"))
        .collect();
    sqlx::query("SELECT pg_notify($1, p) FROM unnest($2::text[]) AS p")
        .bind(NOTIFY_CHANNEL)
        .bind(payloads)
        .execute(pool)
        .await
        .map(|_| ())
}
