//! The connection pool, with a limit on everything that waits for Postgres.
//!
//! The database driver has no such limit: if the database machine disappears
//! without closing its connections (a crash, a failover, a network that drops
//! packets), a query in progress waits for an answer that never comes, and its
//! connection is lost to the pool. The driver offers no TCP keep-alive either.
//!
//! So the driver's pool is not handed out. [`PgPool`] and [`Tx`] take its place
//! and are used the same way (`.execute(&pool)`, `.fetch_one(&mut *tx)`), but
//!
//! * getting a connection, every statement and `COMMIT` end after a limit,
//! * a connection that did not answer in time, or that leads to a server which
//!   takes no writes, is closed instead of going back into the pool,
//! * no connection holds its place in the pool while its health is unknown.
//!
//! A limit that is reached is an ordinary error, so callers fail closed as they
//! do when the database refuses. A `COMMIT` that timed out may still have
//! happened: only its answer is missing.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::stream::{self, BoxStream};
use futures_util::{StreamExt, TryStreamExt};
use sqlx::pool::PoolConnection;
use sqlx::postgres::{
    PgConnectOptions, PgConnection, PgPoolOptions, PgQueryResult, PgRow, PgStatement, PgTypeInfo,
};
use sqlx::{Connection, Describe, Either, Error, Execute, Executor, Postgres};
use tokio::time::timeout;

use crate::{Result, StoreError};

/// For one statement of a running service, unless configured otherwise.
pub const STATEMENT_LIMIT: Duration = Duration::from_secs(5);
/// For housekeeping that may touch many rows, such as deleting old ones.
pub const LONG_LIMIT: Duration = Duration::from_secs(300);
/// For the command line, where a person waits and can press Ctrl-C.
const CLI_LIMIT: Duration = Duration::from_secs(900);
/// For a connection to show that it still answers.
const PING_LIMIT: Duration = Duration::from_secs(1);
/// For a connection to end what it was doing before it goes back.
const RETURN_LIMIT: Duration = Duration::from_secs(2);

/// What each connection of a service asks of the server. They cover the other
/// direction: a gateway that dies must not leave its transaction, and the rows
/// it has locked, behind for the two hours that TCP takes to notice.
fn session_settings(limit: Duration) -> Vec<String> {
    let idle = (2 * limit).max(Duration::from_secs(10));
    vec![
        format!(
            "SET idle_in_transaction_session_timeout = {}",
            idle.as_millis()
        ),
        // Of several cut-off transactions that wait for the same row, each
        // would otherwise get it in turn and keep it for the time above.
        // A little less than the limit here, so that the answer still arrives
        // and the connection stays in use.
        format!("SET lock_timeout = {}", (limit * 9 / 10).as_millis()),
        // A little more than the longest limit here, so that the server also
        // ends what this side has stopped waiting for.
        "SET statement_timeout = '310s'".into(),
        "SET client_connection_check_interval = '5s'".into(),
        "SET tcp_keepalives_idle = 10".into(),
        "SET tcp_keepalives_interval = 3".into(),
        "SET tcp_keepalives_count = 3".into(),
        "SET tcp_user_timeout = '20s'".into(),
    ]
}

/// A pool of connections. Cheap to clone.
#[derive(Clone)]
pub struct PgPool {
    raw: sqlx::PgPool,
    limit: Duration,
    service: bool,
}

impl fmt::Debug for PgPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgPool")
            .field("size", &self.raw.size())
            .field("limit", &self.limit)
            .finish()
    }
}

/// Connect for one command: one statement may take 15 minutes.
pub async fn connect(url: &str, max_connections: u32) -> Result<PgPool> {
    let raw = PgPoolOptions::new()
        .max_connections(max_connections)
        .test_before_acquire(false)
        .before_acquire(|conn, _| Box::pin(still_there(conn)))
        .connect(url)
        .await?;
    Ok(PgPool {
        raw,
        limit: CLI_LIMIT,
        service: false,
    })
}

/// Connect for a process that keeps running and has to survive a failover:
/// `limit` is how long it waits for a connection and for each statement.
pub async fn connect_service(url: &str, max_connections: u32, limit: Duration) -> Result<PgPool> {
    let options: PgConnectOptions = url.parse()?;
    warn_unverified(&options);
    let raw = service_options(limit)
        .max_connections(max_connections)
        .connect_with(options)
        .await?;
    Ok(PgPool {
        raw,
        limit,
        service: true,
    })
}

fn service_options(limit: Duration) -> PgPoolOptions {
    PgPoolOptions::new()
        .acquire_timeout(limit)
        // The driver's own test has no limit, so one dead connection would use
        // up the caller's whole time.
        .test_before_acquire(false)
        .before_acquire(|conn, _| Box::pin(still_there(conn)))
        .after_connect(move |conn, _| Box::pin(prepare_session(conn, limit)))
}

/// An error closes the connection, and the pool opens another one.
async fn still_there(conn: &mut PgConnection) -> sqlx::Result<bool> {
    match timeout(PING_LIMIT, conn.ping()).await {
        Ok(r) => r.map(|()| true),
        Err(_) => Err(no_answer(PING_LIMIT)),
    }
}

/// An error closes the connection, and the pool tries again until its limit.
async fn prepare_session(conn: &mut PgConnection, limit: Duration) -> sqlx::Result<()> {
    // After a failover the old address can lead to the old server for a while.
    let read_only: bool = sqlx::query_scalar(
        "SELECT pg_is_in_recovery() OR current_setting('transaction_read_only') = 'on'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if read_only {
        return Err(io_error(
            std::io::ErrorKind::ReadOnlyFilesystem,
            "this database server takes no writes (a standby, or set to read-only)",
        ));
    }
    let settings = session_settings(limit);
    if conn.execute(settings.join("; ").as_str()).await.is_ok() {
        return Ok(());
    }
    // A server that lacks one of them still gets the others.
    for s in &settings {
        if let Err(e) = conn.execute(s.as_str()).await {
            tracing::debug!(error = %e, setting = s, "the database does not take this setting");
        }
    }
    Ok(())
}

/// Say so when others on the way could read or change what goes to the
/// database, which holds the policy and everything that is remembered.
fn warn_unverified(o: &PgConnectOptions) {
    use sqlx::postgres::PgSslMode::{VerifyCa, VerifyFull};
    let host = o.get_host();
    if is_remote(host) && !matches!(o.get_ssl_mode(), VerifyCa | VerifyFull) {
        tracing::warn!(
            host,
            "the connection to the database is not verified, so another machine could pose as it: \
             add sslmode=verify-full (and sslrootcert, if its certificate needs one) to DATABASE_URL"
        );
    }
}

/// Whether a name looks like one from outside: names without a dot are a
/// Compose service or a machine on the same network.
fn is_remote(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    !host.starts_with('/') && host.trim_end_matches('.').contains('.')
}

fn io_error(kind: std::io::ErrorKind, text: impl Into<String>) -> Error {
    Error::Io(std::io::Error::new(kind, text.into()))
}

fn no_answer(limit: Duration) -> Error {
    io_error(
        std::io::ErrorKind::TimedOut,
        format!("the database did not answer within {limit:?}"),
    )
}

/// Whether an error says that the database cannot be used right now, rather
/// than that it refused this statement: the same work can succeed later.
pub fn is_outage(e: &Error) -> bool {
    match e {
        Error::Io(_) | Error::Tls(_) | Error::Protocol(_) | Error::PoolTimedOut => true,
        Error::Database(d) => d.code().is_some_and(|c| {
            // Connection trouble, out of resources, shutting down or starting
            // up, a canceled statement, a deadlock, no writes here, a lock that
            // somebody kept for too long.
            ["08", "53", "57", "40"].iter().any(|p| c.starts_with(p))
                || matches!(c.as_ref(), "25006" | "55P03")
        }),
        _ => false,
    }
}

impl StoreError {
    /// See [`is_outage`].
    pub fn is_outage(&self) -> bool {
        matches!(self, StoreError::Db(e) if is_outage(e))
    }
}

/// Whether the connection is of no use after this error.
fn is_broken(e: &Error) -> bool {
    match e {
        Error::Io(_) | Error::Tls(_) | Error::Protocol(_) => true,
        Error::Database(d) => d
            .code()
            .is_some_and(|c| c.starts_with("08") || c.starts_with("57P") || c == "25006"),
        _ => false,
    }
}

impl PgPool {
    /// Wrap a pool made elsewhere (tests).
    pub fn from_raw(raw: sqlx::PgPool, limit: Duration) -> Self {
        Self {
            raw,
            limit,
            service: false,
        }
    }

    /// The same connections with another limit per statement.
    pub fn with_limit(&self, limit: Duration) -> Self {
        Self {
            limit,
            ..self.clone()
        }
    }

    /// At least this long per statement.
    pub fn patient(&self, limit: Duration) -> Self {
        self.with_limit(self.limit.max(limit))
    }

    pub fn limit(&self) -> Duration {
        self.limit
    }

    /// The driver's pool, without the limits: migrations, and tests.
    pub fn raw(&self) -> &sqlx::PgPool {
        &self.raw
    }

    pub fn connect_options(&self) -> Arc<PgConnectOptions> {
        self.raw.connect_options()
    }

    /// One more connection to the same database, outside this pool, so that
    /// neither can keep the other waiting. It is opened at the first use.
    pub fn side(&self, limit: Duration) -> Self {
        let options = if self.service {
            service_options(limit)
        } else {
            PgPoolOptions::new().acquire_timeout(limit)
        };
        Self {
            raw: options
                .max_connections(1)
                .connect_lazy_with((*self.raw.connect_options()).clone()),
            limit,
            service: self.service,
        }
    }

    pub async fn acquire(&self) -> sqlx::Result<Conn> {
        Ok(Conn {
            conn: Some(self.raw.acquire().await?),
            limit: self.limit,
            in_tx: false,
            dead: false,
        })
    }

    pub async fn begin(&self) -> sqlx::Result<Tx> {
        let mut c = self.acquire().await?;
        // Set first: whether it happened is unknown if the answer is lost.
        c.in_tx = true;
        c.execute("BEGIN").await?;
        Ok(Tx(c))
    }

    pub async fn close(&self) {
        self.raw.close().await;
    }
}

/// A connection on loan from a [`PgPool`].
pub struct Conn {
    /// Only `None` while it is being dropped.
    conn: Option<PoolConnection<Postgres>>,
    limit: Duration,
    in_tx: bool,
    dead: bool,
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn")
            .field("in_tx", &self.in_tx)
            .field("dead", &self.dead)
            .finish()
    }
}

impl Conn {
    /// The driver's connection, unless it has been given up.
    fn split(&mut self) -> (Option<&mut PgConnection>, &mut bool, Duration) {
        let conn = match self.dead {
            true => None,
            false => self.conn.as_mut().map(|c| &mut **c),
        };
        (conn, &mut self.dead, self.limit)
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let Some(mut conn) = self.conn.take() else {
            return;
        };
        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(h) if !self.dead => h,
            // Closes the socket now, and frees the place in the pool.
            _ => return drop(conn.detach()),
        };
        let in_tx = self.in_tx;
        runtime.spawn(async move {
            if in_tx {
                // Also waits for a statement whose caller went away.
                let undone = timeout(RETURN_LIMIT, conn.execute("ROLLBACK")).await;
                if !matches!(undone, Ok(Ok(_))) {
                    return drop(conn.detach());
                }
            }
            // This is what dropping a pooled connection does (it tests the
            // connection and puts it back), with a limit. When that is reached
            // the connection is dropped, which closes it and frees its place.
            let _ = timeout(RETURN_LIMIT, conn.return_to_pool()).await;
        });
    }
}

fn given_up() -> Error {
    io_error(
        std::io::ErrorKind::NotConnected,
        "the database connection was given up after an earlier error",
    )
}

async fn limited<T>(
    limit: Duration,
    dead: &mut bool,
    work: impl std::future::Future<Output = sqlx::Result<T>>,
) -> sqlx::Result<T> {
    let r = timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err(no_answer(limit)));
    if let Err(e) = &r {
        *dead |= is_broken(e);
    }
    r
}

impl<'c> Executor<'c> for &'c mut Conn {
    type Database = Postgres;

    /// The limit is for the first row and then for each further one.
    fn fetch_many<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxStream<'e, sqlx::Result<Either<PgQueryResult, PgRow>>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        let (conn, dead, limit) = self.split();
        let Some(conn) = conn else {
            return stream::once(async { Err(given_up()) }).boxed();
        };
        let rows = conn.fetch_many(query);
        stream::unfold(Some((rows, dead)), move |state| async move {
            let (mut rows, dead) = state?;
            let next = limited(limit, dead, async { rows.next().await.transpose() }).await;
            match next {
                Ok(None) => None,
                Ok(Some(row)) => Some((Ok(row), Some((rows, dead)))),
                Err(e) => Some((Err(e), None)),
            }
        })
        .boxed()
    }

    fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, sqlx::Result<Option<PgRow>>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        let (conn, dead, limit) = self.split();
        let Some(conn) = conn else {
            return Box::pin(async { Err(given_up()) });
        };
        Box::pin(limited(limit, dead, conn.fetch_optional(query)))
    }

    fn prepare_with<'e, 'q: 'e>(
        self,
        sql: &'q str,
        parameters: &'e [PgTypeInfo],
    ) -> BoxFuture<'e, sqlx::Result<PgStatement<'q>>>
    where
        'c: 'e,
    {
        let (conn, dead, limit) = self.split();
        let Some(conn) = conn else {
            return Box::pin(async { Err(given_up()) });
        };
        Box::pin(limited(limit, dead, conn.prepare_with(sql, parameters)))
    }

    fn describe<'e, 'q: 'e>(self, sql: &'q str) -> BoxFuture<'e, sqlx::Result<Describe<Postgres>>>
    where
        'c: 'e,
    {
        let (conn, dead, limit) = self.split();
        let Some(conn) = conn else {
            return Box::pin(async { Err(given_up()) });
        };
        Box::pin(limited(limit, dead, conn.describe(sql)))
    }
}

impl<'p> Executor<'p> for &'_ PgPool {
    type Database = Postgres;

    /// Reads the whole answer before it gives out the first row.
    fn fetch_many<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxStream<'e, sqlx::Result<Either<PgQueryResult, PgRow>>>
    where
        'p: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        let pool = self.clone();
        stream::once(async move {
            let mut conn = pool.acquire().await?;
            let all: Vec<_> = conn.fetch_many(query).try_collect().await?;
            Ok::<_, Error>(stream::iter(all).map(Ok))
        })
        .try_flatten()
        .boxed()
    }

    fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, sqlx::Result<Option<PgRow>>>
    where
        'p: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        let pool = self.clone();
        Box::pin(async move { pool.acquire().await?.fetch_optional(query).await })
    }

    fn prepare_with<'e, 'q: 'e>(
        self,
        sql: &'q str,
        parameters: &'e [PgTypeInfo],
    ) -> BoxFuture<'e, sqlx::Result<PgStatement<'q>>>
    where
        'p: 'e,
    {
        let pool = self.clone();
        Box::pin(async move { pool.acquire().await?.prepare_with(sql, parameters).await })
    }

    fn describe<'e, 'q: 'e>(self, sql: &'q str) -> BoxFuture<'e, sqlx::Result<Describe<Postgres>>>
    where
        'p: 'e,
    {
        let pool = self.clone();
        Box::pin(async move { pool.acquire().await?.describe(sql).await })
    }
}

/// A transaction. Dropping it without [`Tx::commit`] undoes it.
#[derive(Debug)]
pub struct Tx(Conn);

impl Tx {
    /// After an error the transaction may still have been committed: the
    /// answer can be lost on its way.
    pub async fn commit(mut self) -> sqlx::Result<()> {
        self.0.execute("COMMIT").await?;
        self.0.in_tx = false;
        Ok(())
    }

    pub async fn rollback(mut self) -> sqlx::Result<()> {
        self.0.execute("ROLLBACK").await?;
        self.0.in_tx = false;
        Ok(())
    }
}

impl Deref for Tx {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        &self.0
    }
}

impl DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut Conn {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_outside_is_told_from_a_local_one() {
        for h in ["localhost", "postgres", "127.0.0.1", "[::1]", "/var/run/pg"] {
            assert!(!is_remote(h), "{h}");
        }
        for h in [
            "db.example.com",
            "10.0.0.5",
            "db.internal.",
            "[2001:db8::1]",
        ] {
            assert!(is_remote(h), "{h}");
        }
    }

    #[test]
    fn lost_connections_are_outages_and_refusals_are_not() {
        assert!(is_outage(&no_answer(PING_LIMIT)));
        assert!(is_outage(&Error::PoolTimedOut));
        assert!(!is_outage(&Error::RowNotFound));
        // Somebody closed the pool on purpose.
        assert!(!is_outage(&Error::PoolClosed));
    }
}
