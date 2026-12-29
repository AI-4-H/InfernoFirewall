//! Throwaway databases for integration tests.
//!
//! Set `FW_TEST_DATABASE_URL` to an owner-level connection string
//! (for example `postgres://postgres@localhost:5432/postgres`). Each test gets
//! its own freshly migrated database and a restricted `fw_app` login, so tests
//! exercise row-level security and append-only rules for real. When the
//! variable is unset, [`TestDb::try_new`] returns `None` and tests skip.

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use uuid::Uuid;

use crate::PgPool;

/// Generous, because many tests share one machine.
const LIMIT: Duration = Duration::from_secs(60);

pub struct TestDb {
    /// Owner connection (migrations, admin writes).
    pub owner: PgPool,
    /// Restricted connection as the application role.
    pub app: PgPool,
    admin: PgPool,
    db_name: String,
    role: String,
}

impl TestDb {
    pub async fn try_new() -> Option<Self> {
        let url = std::env::var("FW_TEST_DATABASE_URL").ok()?;
        match Self::new(&url).await {
            Ok(db) => Some(db),
            Err(e) => panic!("could not provision test database: {e}"),
        }
    }

    async fn new(url: &str) -> crate::Result<Self> {
        let base = PgConnectOptions::from_str(url)?;
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(base.clone())
            .await?;
        let admin = PgPool::from_raw(admin, LIMIT);
        let id = Uuid::new_v4().simple().to_string();
        let db_name = format!("fw_test_{}", &id[..12]);
        let role = format!("fw_t_{}", &id[..12]);
        sqlx::query(&format!("CREATE DATABASE {db_name}"))
            .execute(&admin)
            .await?;
        let owner = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(base.clone().database(&db_name))
            .await?;
        let owner = PgPool::from_raw(owner, LIMIT);
        crate::migrate(&owner).await?;
        crate::admin::ensure_app_login(&owner, &role, "test-pass").await?;
        let app = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(
                base.database(&db_name)
                    .username(&role)
                    .password("test-pass"),
            )
            .await?;
        let app = PgPool::from_raw(app, LIMIT);
        Ok(Self {
            owner,
            app,
            admin,
            db_name,
            role,
        })
    }

    /// A way to this database that can be cut.
    pub async fn relay(&self) -> Relay {
        let o = self.app.connect_options();
        Relay::start(format!("{}:{}", o.get_host(), o.get_port())).await
    }

    /// The application role's address through `relay`.
    pub fn url(&self, relay: &Relay) -> String {
        format!(
            "postgres://{}:test-pass@{}/{}?sslmode=disable",
            self.role, relay.addr, self.db_name
        )
    }

    /// Drop the database and role. Call at the end of a test.
    pub async fn cleanup(self) {
        self.app.close().await;
        self.owner.close().await;
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.db_name
        ))
        .execute(&self.admin)
        .await;
        let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {}", self.role))
            .execute(&self.admin)
            .await;
        self.admin.close().await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Away {
    No,
    Machine,
    Network,
}

/// A TCP relay in front of the database, to take the database away in the way
/// a crashed machine does: connections stay open and nothing answers.
pub struct Relay {
    pub addr: SocketAddr,
    away: watch::Sender<Away>,
    lose_commit: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    async fn start(server: String) -> Self {
        #[allow(clippy::expect_used)]
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        #[allow(clippy::expect_used)]
        let addr = listener.local_addr().expect("its address");
        let (away, sees) = watch::channel(Away::No);
        let lose_commit = Arc::new(AtomicBool::new(false));
        let lose = lose_commit.clone();
        let task = tokio::spawn(async move {
            let mut all = tokio::task::JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                all.spawn(relay(client, server.clone(), sees.clone(), lose.clone()));
            }
        });
        Self {
            addr,
            away,
            lose_commit,
            task,
        }
    }

    /// The server is gone. Whoever is connected, or connects now, waits for an
    /// answer for ever, also after [`Relay::restore`].
    pub fn cut(&self) {
        self.away.send_replace(Away::Machine);
    }
    /// The same, but only the network is down: the server still has its
    /// sessions and the rows they have locked.
    pub fn cut_network(&self) {
        self.away.send_replace(Away::Network);
    }

    /// There is a server again, for new connections.
    pub fn restore(&self) {
        self.away.send_replace(Away::No);
    }

    /// The next `COMMIT` reaches the server, and then that connection is cut.
    pub fn lose_next_commit(&self) {
        self.lose_commit.store(true, Ordering::SeqCst);
    }

    /// Whether that has happened.
    pub fn commit_was_lost(&self) -> bool {
        !self.lose_commit.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn relay(
    mut client: TcpStream,
    server: String,
    mut away: watch::Receiver<Away>,
    lose_commit: Arc<AtomicBool>,
) {
    // Keeps the client's side open once the server's side is dropped.
    let silent = std::future::pending::<()>;
    if *away.borrow_and_update() != Away::No {
        return silent().await;
    }
    let Ok(mut up) = TcpStream::connect(server).await else {
        return;
    };
    let (mut from_client, mut from_server) = (vec![0u8; 65536], vec![0u8; 65536]);
    loop {
        tokio::select! {
            _ = away.changed() => break,
            n = client.read(&mut from_client) => {
                let Ok(n @ 1..) = n else { return };
                let sent = &from_client[..n];
                let lose = sent.windows(6).any(|w| w == b"COMMIT")
                    && lose_commit.swap(false, Ordering::SeqCst);
                if up.write_all(sent).await.is_err() { return }
                if lose {
                    // Its answer is read here and goes no further.
                    let _ = up.read(&mut from_server).await;
                    break;
                }
            }
            n = up.read(&mut from_server) => {
                let Ok(n @ 1..) = n else { return };
                if client.write_all(&from_server[..n]).await.is_err() { return }
            }
        }
    }
    if *away.borrow() != Away::Network {
        drop(up);
    }
    silent().await
}
