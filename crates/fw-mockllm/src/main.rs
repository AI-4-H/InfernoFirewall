use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let addr: SocketAddr = std::env::var("MOCKLLM_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:9000".into())
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 9000)));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!(%addr, "mock LLM listening");
    if let Err(e) = axum::serve(
        listener,
        fw_mockllm::router(fw_mockllm::MockState::default()),
    )
    .await
    {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
