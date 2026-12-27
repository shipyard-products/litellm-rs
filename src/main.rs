use litellm_rs::config::AppConfig;
use litellm_rs::store::Store;
use litellm_rs::{AppState, build_router};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = match AppConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(1);
        }
    };

    let store = match Store::connect(&cfg.database_url).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("database connection error: {e}");
            std::process::exit(1);
        }
    };

    let listen_addr = cfg.listen_addr.clone();
    let state = Arc::new(AppState::new(cfg, store).expect("failed to build HTTP client"));
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .unwrap_or_else(|e| panic!("failed to bind {listen_addr}: {e}"));
    tracing::info!("litellm-rs headless gateway listening on {listen_addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server exited with error");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down litellm-rs");
}
