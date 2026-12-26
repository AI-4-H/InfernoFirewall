use fw_gateway::{router, AppState, Config};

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
    let pool = fw_store::connect(&config.database_url, config.db_max_connections)
        .await
        .map_err(|e| format!("database: {e}"))?;
    let (recorder, recorder_task) =
        fw_store::EventRecorder::spawn(pool.clone(), config.recorder_queue);
    let listen = config.listen;
    let state = AppState::new(config, pool, recorder).map_err(|e| format!("gateway: {e}"))?;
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

    let listener = fw_tls::Listener::bind(listen, acceptor)
        .await
        .map_err(|e| format!("cannot bind {listen}: {e}"))?;
    tracing::info!(%listen, tls = listener.is_tls(), "gateway listening");
    if let Some(t) = &tls {
        t.log_serving("gateway");
        t.spawn_reloader();
    }
    // The peer address feeds the client address of usage rows (M16).
    axum::serve(
        listener.with_connect_info(),
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("server: {e}"))?;

    // `state` still holds a recorder handle, so the writer would never see the
    // channel close on its own: close it explicitly, let it drain its queue,
    // and wait so no events are lost.
    tracing::info!("flushing recorded events");
    state.recorder.close();
    let _ = recorder_task.await;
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
