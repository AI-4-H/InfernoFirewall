//! Listening for Postgres notifications, for as long as the process runs.
//!
//! Notifications are not kept for anyone who is away, so what matters is to
//! notice that the connection is gone, also when it broke without a word, and
//! to say so: after [`Heard::Connected`] the caller reads again whatever the
//! notifications are about.

use std::time::Duration;

use sqlx::postgres::PgListener;
use sqlx::Executor;
use tokio::time::{sleep, timeout};

use crate::PgPool;

/// How long nothing may arrive before the connection has to show that it lives.
const QUIET: Duration = Duration::from_secs(5);
const PING_LIMIT: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq, Eq)]
pub enum Heard {
    /// Listening from now on. Notifications sent before this may be lost.
    Connected,
    /// The payload of a notification.
    Notice(String),
}

/// One channel, on a connection of its own.
pub struct Listener {
    pool: PgPool,
    channel: &'static str,
    inner: Option<PgListener>,
}

impl Listener {
    pub fn new(pool: PgPool, channel: &'static str) -> Self {
        Self {
            pool,
            channel,
            inner: None,
        }
    }

    /// The next thing to know. Reconnects by itself, so this has no error.
    pub async fn next(&mut self) -> Heard {
        loop {
            let Some(l) = &mut self.inner else {
                match self.connect().await {
                    Ok(l) => {
                        self.inner = Some(l);
                        return Heard::Connected;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, channel = self.channel, "cannot listen for changes; retrying");
                        sleep(RETRY).await;
                        continue;
                    }
                }
            };
            let lost = match timeout(QUIET, l.try_recv()).await {
                Ok(Ok(Some(n))) => return Heard::Notice(n.payload().to_string()),
                Ok(Ok(None)) => "it was closed".to_string(),
                Ok(Err(e)) => e.to_string(),
                Err(_) => match timeout(PING_LIMIT, l.execute("SELECT 1")).await {
                    Ok(Ok(_)) => continue,
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "it no longer answers".to_string(),
                },
            };
            tracing::warn!(reason = %lost, channel = self.channel, "lost the connection that listens for changes; reconnecting");
            self.inner = None;
        }
    }

    async fn connect(&self) -> sqlx::Result<PgListener> {
        if self.pool.raw().is_closed() {
            // Closed on purpose: there is nothing left to listen to.
            std::future::pending::<()>().await;
        }
        let limit = self.pool.limit();
        let open = async {
            let mut l = PgListener::connect_with(self.pool.side(limit).raw()).await?;
            l.eager_reconnect(false);
            l.listen(self.channel).await?;
            Ok(l)
        };
        timeout(limit, open)
            .await
            .unwrap_or(Err(sqlx::Error::PoolTimedOut))
    }
}
