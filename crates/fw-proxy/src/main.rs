use std::sync::Arc;

use fw_audit::WriterConfig;
use fw_proxy::{Config, Proxy, RollupWriter};
use fw_store::usage::UsageWriter;
use tokio::net::TcpListener;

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
    let pool = fw_store::connect(&config.database_url, config.db_max_connections)
        .await
        .map_err(|e| format!("database: {e}"))?;
    let mut writer_config = WriterConfig::new(config.node.clone());
    writer_config.queue = config.audit_queue;
    let (audit, audit_task) = fw_audit::AuditWriter::spawn(pool.clone(), writer_config);

    let signer = match &config.audit_signing_key {
        Some(k) => Some(Arc::new(
            fw_audit::Signer::from_hex(k).map_err(|e| format!("FW_AUDIT_SIGNING_KEY: {e}"))?,
        )),
        None => None,
    };
    let checkpoint_task = match &signer {
        Some(signer) => Some(fw_audit::spawn_checkpointer(
            pool.clone(),
            config.node.clone(),
            signer.clone(),
            config.audit_checkpoint_interval,
        )),
        None => {
            tracing::warn!(
                "FW_AUDIT_SIGNING_KEY is not set: proxy records are chained but not signed, \
                 so deleting the end of a proxy chain cannot be detected"
            );
            None
        }
    };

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
        pool,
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

    let serve = proxy.serve_with(listener, acceptor);
    tokio::pin!(serve);
    tokio::select! {
        result = &mut serve => {
            if let Err(e) = result {
                tracing::error!(error = %e, "proxy listener stopped");
            }
        }
        _ = shutdown_signal() => {}
    }

    // The proxy's own records are ordinary audit records: write out what is
    // queued before the process goes, so the chain is not left with an unflushed
    // tail.
    tracing::info!("flushing proxy audit records");
    audit.flush().await;
    let _ = audit_task.await;
    tracing::info!("flushing proxy usage and metrics");
    proxy.flush_usage().await?;
    if let Some(t) = checkpoint_task {
        let _ = t.await;
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
