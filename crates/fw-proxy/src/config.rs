use std::net::SocketAddr;
use std::time::Duration;

/// Forward-proxy settings, read from environment variables.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub listen: SocketAddr,
    pub database_url: String,
    pub db_max_connections: u32,
    /// How long to wait for a database connection and for each statement
    /// (`FW_DB_TIMEOUT_MS`).
    pub db_timeout: Duration,
    /// The chain these records go into (`FW_PROXY_NODE`). Give every proxy
    /// process its own, as with a gateway.
    pub node: String,
    /// True when `node` came from the host/process fallback instead of
    /// `FW_PROXY_NODE`.
    pub node_fallback_used: bool,
    /// Refuse loopback and private addresses when opening a tunnel
    /// (`FW_PROXY_DENY_PRIVATE`). Link-local addresses, which include the cloud
    /// metadata service, are always refused.
    pub deny_private: bool,
    /// Largest header block a client may send (`FW_PROXY_MAX_HEADER_BYTES`).
    pub max_header_bytes: usize,
    /// Time allowed to reach the provider address (`FW_PROXY_CONNECT_TIMEOUT_MS`).
    pub connect_timeout: Duration,
    /// Time a client has to send its `CONNECT` and headers
    /// (`FW_PROXY_HEADER_TIMEOUT_MS`). Without it a connection that sends
    /// nothing is held open for nothing, and it needs no key to do so.
    pub header_timeout: Duration,
    /// A tunnel that carries nothing in either direction for this long is
    /// closed (`FW_PROXY_IDLE_TIMEOUT_SECS`).
    pub idle_timeout: Duration,
    /// Connections served at once (`FW_PROXY_MAX_CONNECTIONS`); more wait in
    /// the listen backlog.
    pub max_connections: usize,
    /// Unauthenticated connections served at once (`FW_PROXY_MAX_PREAUTH_CONNECTIONS`).
    pub max_preauth_connections: usize,
    /// Unauthenticated connections from one address at once
    /// (`FW_PROXY_MAX_PREAUTH_CONNECTIONS_PER_ADDRESS`).
    pub max_preauth_per_address: usize,
    /// Audit records queued before they are dropped (`FW_PROXY_AUDIT_QUEUE`).
    pub audit_queue: usize,
    /// Usage rows queued before they are dropped (`FW_PROXY_USAGE_QUEUE`).
    pub usage_queue: usize,
    /// How often the proxy usage writer flushes (`FW_PROXY_USAGE_FLUSH_MS`).
    pub usage_flush: Duration,
    /// Ed25519 seed for checkpoints, 64 hex characters (`FW_AUDIT_SIGNING_KEY`;
    /// none without it, so proxy records can be chained but not signed).
    pub audit_signing_key: Option<String>,
    /// Interval for writing proxy checkpoints (`FW_AUDIT_CHECKPOINT_SECS`).
    pub audit_checkpoint_interval: Duration,
    /// Log each `CONNECT` request as a debug event (`FW_PROXY_DEBUG_LOG_REQUESTS`).
    pub debug_log_requests: bool,
}

fn default_node() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
    format!("fw-proxy-{host}")
}

impl Default for Config {
    fn default() -> Self {
        Self {
            // Not 8080: that is the gateway's default, and the two often share a host.
            listen: std::net::SocketAddr::from(([127, 0, 0, 1], 3128)),
            database_url: String::new(),
            db_max_connections: 8,
            db_timeout: fw_store::db::STATEMENT_LIMIT,
            // Do not give every proxy process the same chain by default. A node
            // name from the host is enough when FW_PROXY_NODE is not supplied,
            // but the start-up log should say that this is a fallback.
            node: default_node(),
            node_fallback_used: true,
            deny_private: true,
            max_header_bytes: 16_384,
            connect_timeout: Duration::from_millis(5_000),
            header_timeout: Duration::from_millis(10_000),
            idle_timeout: Duration::from_secs(600),
            max_connections: 1024,
            max_preauth_connections: 128,
            max_preauth_per_address: 10,
            audit_queue: 8_192,
            usage_queue: 8_192,
            usage_flush: Duration::from_secs(1),
            audit_signing_key: None,
            audit_checkpoint_interval: Duration::from_secs(60),
            debug_log_requests: false,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let mut c = Self::default();
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if let Ok(v) = std::env::var("FW_PROXY_LISTEN") {
            c.listen = v.parse().map_err(|e| format!("FW_PROXY_LISTEN: {e}"))?;
        }
        c.database_url =
            std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required".to_string())?;
        c.db_max_connections = num("FW_DB_MAX_CONNECTIONS", c.db_max_connections)?;
        c.db_timeout =
            Duration::from_millis(num("FW_DB_TIMEOUT_MS", c.db_timeout.as_millis() as u64)?);
        if c.db_timeout < Duration::from_millis(100) {
            return Err("FW_DB_TIMEOUT_MS: expected at least 100".into());
        }
        if let Some(v) = env("FW_PROXY_NODE") {
            c.node = v.trim().to_string();
            c.node_fallback_used = false;
        } else {
            c.node_fallback_used = true;
        }
        c.deny_private = flag("FW_PROXY_DENY_PRIVATE", c.deny_private)?;
        c.max_header_bytes = num("FW_PROXY_MAX_HEADER_BYTES", c.max_header_bytes)?;
        c.connect_timeout = Duration::from_millis(num(
            "FW_PROXY_CONNECT_TIMEOUT_MS",
            c.connect_timeout.as_millis() as u64,
        )?);
        c.header_timeout = Duration::from_millis(num(
            "FW_PROXY_HEADER_TIMEOUT_MS",
            c.header_timeout.as_millis() as u64,
        )?);
        c.idle_timeout =
            Duration::from_secs(num("FW_PROXY_IDLE_TIMEOUT_SECS", c.idle_timeout.as_secs())?);
        c.max_connections = num("FW_PROXY_MAX_CONNECTIONS", c.max_connections)?;
        c.max_preauth_connections = num(
            "FW_PROXY_MAX_PREAUTH_CONNECTIONS",
            c.max_preauth_connections,
        )?;
        c.max_preauth_per_address = num(
            "FW_PROXY_MAX_PREAUTH_CONNECTIONS_PER_ADDRESS",
            c.max_preauth_per_address,
        )?;
        c.audit_queue = num("FW_PROXY_AUDIT_QUEUE", c.audit_queue)?;
        c.usage_queue = num("FW_PROXY_USAGE_QUEUE", c.usage_queue)?;
        c.usage_flush = Duration::from_millis(num(
            "FW_PROXY_USAGE_FLUSH_MS",
            c.usage_flush.as_millis() as u64,
        )?);
        c.audit_checkpoint_interval = Duration::from_secs(num(
            "FW_AUDIT_CHECKPOINT_SECS",
            c.audit_checkpoint_interval.as_secs(),
        )?);
        c.debug_log_requests = flag("FW_PROXY_DEBUG_LOG_REQUESTS", c.debug_log_requests)?;
        if let Some(k) = env("FW_AUDIT_SIGNING_KEY") {
            fw_audit::Signer::from_hex(&k).map_err(|e| format!("FW_AUDIT_SIGNING_KEY: {e}"))?;
            c.audit_signing_key = Some(k);
        }
        Ok(c)
    }
}

fn num<T: std::str::FromStr>(name: &str, fallback: T) -> Result<T, String> {
    match std::env::var(name) {
        Ok(v) if v.trim().is_empty() => Ok(fallback),
        Ok(v) => v
            .trim()
            .parse()
            .map_err(|_| format!("{name}: not a number: {v}")),
        Err(_) => Ok(fallback),
    }
}

fn flag(name: &str, fallback: bool) -> Result<bool, String> {
    match std::env::var(name) {
        Ok(v) if v.trim().is_empty() => Ok(fallback),
        Ok(v) => match v.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            other => Err(format!("{name}: not a flag: {other}")),
        },
        Err(_) => Ok(fallback),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Process env is shared by parallel test threads; tests that set or remove
    // variables the sibling tests read must not interleave.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn the_default_listener_is_local_and_the_default_is_closed_to_private_targets() {
        let c = Config::default();
        assert_eq!(c.listen.port(), 3128);
        assert!(c.listen.ip().is_loopback());
        assert!(c.deny_private);
    }

    #[test]
    fn the_default_node_is_derived_from_the_host_or_process() {
        let c = Config::default();
        assert!(c.node.starts_with("fw-proxy-"));
        assert!(c.node_fallback_used);
    }

    #[test]
    fn a_named_node_is_not_reported_as_a_fallback() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        std::env::set_var("FW_PROXY_NODE", "proxy-test-node");
        std::env::set_var("DATABASE_URL", "postgres://postgres@127.0.0.1/postgres");
        let c = Config::from_env().expect("from_env");
        assert_eq!(c.node, "proxy-test-node");
        assert!(!c.node_fallback_used);
        std::env::remove_var("FW_PROXY_NODE");
        std::env::remove_var("DATABASE_URL");
    }

    #[test]
    fn flags_and_numbers_read_from_the_environment() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        std::env::set_var("FW_PROXY_LISTEN", "127.0.0.1:18080");
        std::env::set_var("FW_PROXY_DENY_PRIVATE", "0");
        std::env::set_var("FW_PROXY_CONNECT_TIMEOUT_MS", "1200");
        std::env::set_var("FW_PROXY_MAX_PREAUTH_CONNECTIONS", "32");
        std::env::set_var("FW_PROXY_MAX_PREAUTH_CONNECTIONS_PER_ADDRESS", "4");
        std::env::set_var("FW_PROXY_USAGE_QUEUE", "512");
        std::env::set_var("FW_PROXY_USAGE_FLUSH_MS", "250");
        std::env::set_var("FW_PROXY_DEBUG_LOG_REQUESTS", "1");
        std::env::set_var("FW_AUDIT_CHECKPOINT_SECS", "120");
        std::env::set_var("DATABASE_URL", "postgres://postgres@127.0.0.1/postgres");
        let c = Config::from_env().expect("from_env");
        assert_eq!(c.listen.port(), 18080);
        assert!(!c.deny_private);
        assert_eq!(c.connect_timeout.as_millis(), 1200);
        assert_eq!(c.max_preauth_connections, 32);
        assert_eq!(c.max_preauth_per_address, 4);
        assert_eq!(c.usage_queue, 512);
        assert_eq!(c.usage_flush.as_millis(), 250);
        assert!(c.debug_log_requests);
        assert_eq!(c.audit_checkpoint_interval.as_secs(), 120);
        assert!(c.audit_signing_key.is_none());
        for name in [
            "FW_PROXY_LISTEN",
            "FW_PROXY_DENY_PRIVATE",
            "FW_PROXY_CONNECT_TIMEOUT_MS",
            "FW_PROXY_MAX_PREAUTH_CONNECTIONS",
            "FW_PROXY_MAX_PREAUTH_CONNECTIONS_PER_ADDRESS",
            "FW_PROXY_USAGE_QUEUE",
            "FW_PROXY_USAGE_FLUSH_MS",
            "FW_PROXY_DEBUG_LOG_REQUESTS",
            "FW_AUDIT_CHECKPOINT_SECS",
            "DATABASE_URL",
        ] {
            std::env::remove_var(name);
        }
    }
}
