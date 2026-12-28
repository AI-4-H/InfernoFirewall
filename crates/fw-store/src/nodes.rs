//! One running process per name.
//!
//! Two gateways with one name would export records twice and overwrite each
//! other's metrics. So a process claims its name in the database before it
//! starts to work, and keeps saying that it lives. The same heartbeat tells it
//! whether the database takes its writes, which is most of being ready.
//!
//! A process that was killed leaves its claim behind. Its successor watches the
//! claim for [`WATCH`] and takes it over if nothing moves.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sqlx::Row;
use tokio::time::{sleep, Instant};
use uuid::Uuid;

use crate::{PgPool, StoreError};

/// Between two signs of life.
const BEAT: Duration = Duration::from_secs(2);
/// The longest a sign of life may take before the database counts as away.
const BEAT_LIMIT: Duration = Duration::from_secs(3);
/// How long a claim has to stand still before it is taken over: longer than
/// a live process with a slow database goes without a beat.
const WATCH: Duration = Duration::from_secs(8);
const LOOK: Duration = Duration::from_millis(500);

#[derive(Debug, thiserror::Error)]
pub enum ClaimError {
    #[error("{0}")]
    Taken(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for ClaimError {
    fn from(e: sqlx::Error) -> Self {
        // undefined_table
        if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("42P01") {
            return StoreError::Other(
                "the database is older than this program: run `fw migrate` first".into(),
            )
            .into();
        }
        StoreError::from(e).into()
    }
}

/// Who asks for a name.
#[derive(Debug, Clone)]
pub struct Process {
    pub name: String,
    /// `gateway` or `proxy`.
    pub kind: &'static str,
    /// The setting that holds the name, for error messages.
    pub setting: &'static str,
    pub version: &'static str,
}

/// A name that belongs to this process.
pub struct Claim {
    pool: PgPool,
    who: Process,
    host: String,
    instance: Uuid,
    alive: AtomicBool,
}

impl Claim {
    /// Take the name. This returns at once if it is free, and otherwise when
    /// it is clear whether the process that has it still runs.
    pub async fn take(pool: &PgPool, who: Process) -> Result<Self, ClaimError> {
        let claim = Self {
            pool: pool.side(BEAT_LIMIT),
            host: host(),
            who,
            instance: Uuid::new_v4(),
            alive: AtomicBool::new(true),
        };
        claim.acquire().await?;
        Ok(claim)
    }

    /// Different for every process, also for two that had the same name.
    pub fn instance(&self) -> Uuid {
        self.instance
    }

    /// Whether the last sign of life reached the database, and the name is
    /// still this process's.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    async fn acquire(&self) -> Result<(), ClaimError> {
        let name = &self.who.name;
        let mut first: Option<(Uuid, i64, Instant)> = None;
        loop {
            let row = sqlx::query(
                "SELECT instance, beat, kind, host, seen_at::timestamptz(0)::text AS seen
                   FROM gateway_nodes WHERE name = $1",
            )
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else {
                if self.insert().await? {
                    return Ok(());
                }
                continue; // somebody was faster
            };
            let (holder, beat): (Uuid, i64) = (row.get("instance"), row.get("beat"));
            if holder == self.instance {
                return Ok(());
            }
            let (kind, host, seen): (String, String, String) =
                (row.get("kind"), row.get("host"), row.get("seen"));
            let (was, at, since) = *first.get_or_insert_with(|| {
                tracing::info!(
                    name,
                    last_seen = seen,
                    "this name was in use; making sure that nobody uses it now"
                );
                (holder, beat, Instant::now())
            });
            if (was, at) != (holder, beat) {
                return Err(ClaimError::Taken(format!(
                    "the name `{name}` is in use by another {kind} that is running now (host \
                     `{host}`). Every process needs a name of its own: set {} here to another one",
                    self.who.setting
                )));
            }
            if since.elapsed() >= WATCH && self.replace(holder, beat).await? {
                return Ok(());
            }
            sleep(LOOK).await;
        }
    }

    async fn insert(&self) -> sqlx::Result<bool> {
        // Names nobody has used for a month, such as those of old containers.
        sqlx::query("DELETE FROM gateway_nodes WHERE seen_at < now() - interval '30 days'")
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "INSERT INTO gateway_nodes (name, instance, kind, host, version)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (name) DO NOTHING",
        )
        .bind(&self.who.name)
        .bind(self.instance)
        .bind(self.who.kind)
        .bind(&self.host)
        .bind(self.who.version)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() == 1)
    }

    async fn replace(&self, holder: Uuid, beat: i64) -> sqlx::Result<bool> {
        sqlx::query(
            "UPDATE gateway_nodes
                SET instance = $2, kind = $3, host = $4, version = $5, beat = beat + 1,
                    started_at = now(), seen_at = now()
              WHERE name = $1 AND instance = $6 AND beat = $7",
        )
        .bind(&self.who.name)
        .bind(self.instance)
        .bind(self.who.kind)
        .bind(&self.host)
        .bind(self.who.version)
        .bind(holder)
        .bind(beat)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() == 1)
    }

    async fn beat(&self) -> sqlx::Result<bool> {
        sqlx::query(
            "UPDATE gateway_nodes SET beat = beat + 1, seen_at = now()
              WHERE name = $1 AND instance = $2",
        )
        .bind(&self.who.name)
        .bind(self.instance)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() == 1)
    }

    /// Keep the name for as long as the process runs. Returns only when
    /// another process has it, and then this one has to stop.
    pub async fn keep(&self) -> String {
        loop {
            sleep(BEAT).await;
            match self.beat().await {
                Ok(true) => {
                    if !self.alive.swap(true, Ordering::Relaxed) {
                        tracing::info!("the database takes writes again");
                    }
                }
                // The database was restored or failed over to an older state,
                // or another process took this one for dead.
                Ok(false) => {
                    self.alive.store(false, Ordering::Relaxed);
                    match self.acquire().await {
                        Ok(()) => tracing::warn!(name = self.who.name, "claimed the name again"),
                        Err(ClaimError::Taken(why)) => return why,
                        Err(e) => tracing::warn!(error = %e, "the name could not be claimed again"),
                    }
                }
                Err(e) => {
                    if self.alive.swap(false, Ordering::Relaxed) {
                        tracing::error!(error = %e, "the database does not take writes");
                    }
                }
            }
        }
    }

    /// Give the name back, so that a successor can start at once.
    pub async fn release(&self) {
        let r = sqlx::query("DELETE FROM gateway_nodes WHERE name = $1 AND instance = $2")
            .bind(&self.who.name)
            .bind(self.instance)
            .execute(&self.pool)
            .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "the name was not given back; a successor waits a moment");
        }
    }
}

/// The machine's name, for people who look for the other process.
fn host() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".into())
}
