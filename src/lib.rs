pub mod admin;
pub mod config;
pub mod proxy;
pub mod quota;
pub mod store;

use crate::config::AppConfig;
use crate::proxy::ModelCatalogCache;
use crate::quota::RateLimiter;
use crate::store::Store;
use axum::routing::{get, post};
use axum::Router;
use std::sync::Arc;
use std::time::Duration;
use tower_http::trace::TraceLayer;

pub struct AppState {
    pub config: AppConfig,
    pub store: Store,
    pub limiter: RateLimiter,
    pub http: reqwest::Client,
    pub model_cache: ModelCatalogCache,
}

impl AppState {
    pub fn new(config: AppConfig, store: Store) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .build()?;
        Ok(Self {
            config,
            store,
            limiter: RateLimiter::new(),
            http,
            model_cache: ModelCatalogCache::new(Duration::from_secs(300)),
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Health
        .route("/health", get(admin::health))
        .route("/health/liveliness", get(admin::health))
        // OpenAI / Anthropic Data Plane
        .route("/v1/models", get(proxy::list_models))
        .route("/v1/chat/completions", post(proxy::chat_completions))
        .route("/v1/messages", post(proxy::anthropic_messages))
        // LiteLLM Admin & Tenant Quota API (consumed by dsh-litellm-panel)
        .route("/key/generate", post(admin::key_generate))
        .route("/key/info", get(admin::key_info))
        .route("/key/update", post(admin::key_update))
        .route("/key/delete", post(admin::key_delete))
        .route("/user/info", get(admin::user_info))
        .route("/spend/logs", get(admin::spend_logs))
        // New-API / Sub2API compatibility subset
        .route("/api/status", get(admin::newapi_status))
        .route("/api/user/self", get(admin::newapi_user_self))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
