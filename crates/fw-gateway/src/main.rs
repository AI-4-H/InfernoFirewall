use std::sync::Arc;
use std::time::Duration;

use fw_gateway::{router, AppState, Config};
use fw_store::nodes::{Claim, Process};
use fw_tls::stop::{Signals, Stop};

/// Database connections outside the pool: three that listen for changes and one
/// for the heartbeat.
const OWN_CONNECTIONS: u32 = 4;
/// For everything still queued to be written, after the last request.
const FLUSH_LIMIT: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() {
    // Logs as before; traces too when an OpenTelemetry collector is named.
    let telemetry = match fw_telemetry::init("fw-gateway") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("fatal: {e}");
            std::process::exit(1);
        }
    };
    let outcome = run().await;
    // Send the last spans (the shutdown's own included) before going.
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    if let Err(e) = outcome {
        tracing::error!("fatal: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;
    for w in config.warnings() {
        tracing::warn!("{w}");
    }
    // TLS on every listener of this process, when FW_TLS_CERT and FW_TLS_KEY
    // are set. Checked first, so a bad certificate stops startup before
    // anything else runs.
    let tls = fw_tls::Tls::from_env()?;
    let acceptor = match &tls {
        Some(t) => Some(t.acceptor(fw_tls::ALPN_HTTP1)?),
        None => None,
    };
    let pool = fw_store::connect_service(
        &config.database_url,
        config
            .db_max_connections
            .saturating_sub(OWN_CONNECTIONS)
            .max(4),
        config.db_timeout,
    )
    .await
    .map_err(|e| format!("database: {e}"))?;
    let name = Process {
        name: config.node_id.clone(),
        kind: "gateway",
        setting: "FW_NODE_ID",
        version: env!("CARGO_PKG_VERSION"),
    };
    let claim = Arc::new(Claim::take(&pool, name).await.map_err(|e| e.to_string())?);
    let (recorder, recorder_task) =
        fw_store::EventRecorder::spawn(pool.clone(), config.recorder_queue);
    let listen = config.listen;
    let state = AppState::new(config, pool, recorder).map_err(|e| format!("gateway: {e}"))?;
    state.claimed(claim.clone());
    let kept = claim.clone();
    let mut lost = tokio::spawn(async move { kept.keep().await });
    state.spawn_policy_tasks();
    state.spawn_approval_tasks()?;
    state.spawn_audit_tasks()?;
    state.spawn_console_tasks();
    state.spawn_probe_tasks();
    if let Some(addr) = state.config.metrics_listen {
        let l = fw_tls::Listener::bind(addr, acceptor.clone())
            .await
            .map_err(|e| format!("cannot bind metrics address {addr}: {e}"))?;
        tracing::info!(%addr, tls = l.is_tls(), "metrics listening");
        let m = fw_gateway::metrics::router(state.clone());
        tokio::spawn(async move {
            if let Err(e) = axum::serve(l, m).await {
                tracing::error!(error = %e, "metrics server stopped");
            }
        });
    }
    let app = router(state.clone());

    let mut signals = Signals::listen();
    let listener = fw_tls::Listener::bind(listen, acceptor)
        .await
        .map_err(|e| format!("cannot bind {listen}: {e}"))?;
    tracing::info!(%listen, tls = listener.is_tls(), "gateway listening");
    if let Some(t) = &tls {
        t.log_serving("gateway");
        t.spawn_reloader();
    }
    // The peer address feeds the client address of usage rows (M16).
    let limits = fw_tls::serve::Limits {
        max_connections: state.config.max_connections,
        finish: state.config.shutdown_timeout,
        ..Default::default()
    };
    let mut failed = None;
    let stop = async {
        let asked = tokio::select! {
            s = signals.next() => s,
            why = &mut lost => {
                failed = Some(why.unwrap_or_else(|e| format!("the heartbeat ended: {e}")));
                Stop::Orderly
            }
        };
        state.stop_soon();
        if let Some(why) = &failed {
            tracing::error!("stopping: {why}");
        }
        // Whoever pressed Ctrl-C is waiting for it.
        if asked == Stop::Orderly && !state.config.drain.is_zero() {
            tracing::info!(
                seconds = state.config.drain.as_secs(),
                "still serving while load balancers notice"
            );
            tokio::select! {
                () = tokio::time::sleep(state.config.drain) => {}
                _ = signals.next() => {}
            }
        }
        tracing::info!("finishing the requests in progress");
    };
    fw_tls::serve::serve(listener, app, limits, stop).await;

    tracing::info!("writing what is queued");
    let last = async {
        // `state` still holds a recorder handle, so the writer would never see
        // the channel close on its own: close it explicitly, let it drain its
        // queue, and wait so no events are lost.
        state.recorder.close();
        let _ = recorder_task.await;
        if let Err(e) = state.usage.flush().await {
            tracing::warn!(error = %e, "the last usage rows were not written");
        }
        // Write out the audit queue and sign the final head so a clean shutdown
        // leaves nothing unpinned.
        state.audit.flush().await;
        if let Some(signer) = &state.signer {
            if let Err(e) =
                fw_audit::write_checkpoints(&state.pool, &state.config.node_id, signer).await
            {
                tracing::error!(error = %e, "final audit checkpoint failed");
            }
        }
    };
    if tokio::time::timeout(FLUSH_LIMIT, last).await.is_err() {
        tracing::error!(
            audit_records = state.audit.queue_depth(),
            "the database did not take everything that was queued; the rest is lost"
        );
    }
    claim.release().await;
    failed.map_or(Ok(()), Err)
}
