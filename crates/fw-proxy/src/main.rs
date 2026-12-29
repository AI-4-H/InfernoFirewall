use std::sync::Arc;
use std::time::Duration;

use fw_audit::WriterConfig;
use fw_proxy::{Config, Proxy, RollupWriter};
use fw_store::nodes::{Claim, Process};
use fw_store::usage::UsageWriter;
use fw_tls::stop::Signals;
use tokio::net::TcpListener;

/// For everything still queued to be written, after the stop.
const FLUSH_LIMIT: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() {
    // Logs as before; traces too when an OpenTelemetry collector is named.
    let telemetry = match fw_telemetry::init("fw-proxy") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("fatal: {e}");
            std::process::exit(1);
        }
    };
    let outcome = run().await;
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    if let Err(e) = outcome {
        tracing::error!("fatal: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;
    // TLS on the listener itself, when FW_TLS_CERT and FW_TLS_KEY are set.
    // Checked first, so a bad certificate stops startup before anything runs.
    let tls = fw_tls::Tls::from_env()?;
    let acceptor = match &tls {
        Some(t) => Some(t.acceptor(fw_tls::ALPN_HTTP1)?),
        None => None,
    };
    // One connection of those allowed is for the heartbeat.
    let pool = fw_store::connect_service(
        &config.database_url,
        config.db_max_connections.saturating_sub(1).max(2),
        config.db_timeout,
    )
    .await
    .map_err(|e| format!("database: {e}"))?;
    let name = Process {
        name: config.node.clone(),
        kind: "proxy",
        setting: "FW_PROXY_NODE",
        version: env!("CARGO_PKG_VERSION"),
    };
    let claim = Arc::new(Claim::take(&pool, name).await.map_err(|e| e.to_string())?);
    let kept = claim.clone();
    let mut lost = tokio::spawn(async move { kept.keep().await });
    let mut writer_config = WriterConfig::new(config.node.clone());
    writer_config.queue = config.audit_queue;
    let (audit, _writer_task) = fw_audit::AuditWriter::spawn(pool.clone(), writer_config);

    let signer = match &config.audit_signing_key {
        Some(k) => Some(Arc::new(
            fw_audit::Signer::from_hex(k).map_err(|e| format!("FW_AUDIT_SIGNING_KEY: {e}"))?,
        )),
        None => None,
    };
    match &signer {
        Some(signer) => {
            fw_audit::spawn_checkpointer(
                pool.clone(),
                config.node.clone(),
                signer.clone(),
                config.audit_checkpoint_interval,
            );
        }
        None => tracing::warn!(
            "FW_AUDIT_SIGNING_KEY is not set: proxy records are chained but not signed, \
             so deleting the end of a proxy chain cannot be detected"
        ),
    }

    if config.node_fallback_used {
        tracing::warn!(
            node = %config.node,
            "FW_PROXY_NODE is not set: the audit chain name came from HOSTNAME/COMPUTERNAME or \
             the process id, so this proxy may start a new chain after a restart"
        );
    }

    let usage_writer = UsageWriter::spawn(pool.clone(), config.usage_queue, config.usage_flush);
    let rollup_writer = RollupWriter::spawn(pool.clone(), config.node.clone());
    let proxy = Proxy::new(
        config.clone(),
        pool.clone(),
        audit.clone(),
        usage_writer,
        rollup_writer,
    );

    let listen = config.listen;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot bind {listen}: {e}"))?;
    tracing::info!(%listen, node = %config.node, tls = tls.is_some(), "forward proxy listening");
    if let Some(t) = &tls {
        t.log_serving("proxy");
        t.spawn_reloader();
    }

    let mut signals = Signals::listen();
    let mut failed = None;
    let serve = proxy.serve_with(listener, acceptor);
    tokio::pin!(serve);
    tokio::select! {
        result = &mut serve => {
            if let Err(e) = result {
                tracing::error!(error = %e, "proxy listener stopped");
            }
        }
        _ = signals.next() => {}
        why = &mut lost => {
            let why = why.unwrap_or_else(|e| format!("the heartbeat ended: {e}"));
            tracing::error!("stopping: {why}");
            failed = Some(why);
        }
    }

    // The proxy's own records are ordinary audit records: write out what is
    // queued before the process goes, and sign the new end of the chain.
    tracing::info!("writing what is queued");
    let last = async {
        audit.flush().await;
        if let Err(e) = proxy.flush_usage().await {
            tracing::warn!(error = %e, "the last usage rows were not all written");
        }
        if let Some(signer) = &signer {
            if let Err(e) = fw_audit::write_checkpoints(&pool, &config.node, signer).await {
                tracing::error!(error = %e, "final audit checkpoint failed");
            }
        }
    };
    if tokio::time::timeout(FLUSH_LIMIT, last).await.is_err() {
        tracing::error!(
            audit_records = audit.queue_depth(),
            "the database did not take everything that was queued; the rest is lost"
        );
    }
    claim.release().await;
    failed.map_or(Ok(()), Err)
}
