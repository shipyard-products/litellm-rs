use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use litellm_rs::config::{AppConfig, ModelPricing, UpstreamConfig, UpstreamKind};
use litellm_rs::store::Store;
use litellm_rs::{AppState, build_router};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

async fn spawn_mock_upstream() -> String {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            let model = body
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("mock-model")
                .to_string();
            Json(json!({
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "hello from mock upstream" },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 1000,
                    "total_tokens": 2000
                }
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn make_test_app(upstream_url: String) -> Router {
    let cfg = AppConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        database_url: "sqlite::memory:".to_string(),
        master_key: "sk-master-test-secret".to_string(),
        request_timeout_secs: 15,
        upstreams: vec![UpstreamConfig {
            id: "mock-newapi".to_string(),
            kind: UpstreamKind::NewApi,
            base_url: upstream_url,
            api_key: Some("upstream-secret".to_string()),
            api_key_env: None,
            priority: 10,
            enabled: true,
            discover_models: true,
            default_input_cost_per_1m: 0.5,
            default_output_cost_per_1m: 1.5,
            models: vec![ModelPricing {
                id: "deepseek-chat".to_string(),
                upstream_model: Some("deepseek-v3".to_string()),
                // $500 per 1M input + $500 per 1M output -> 1000+1000 tokens = $1.00 USD per call
                input_cost_per_1m: 500.0,
                output_cost_per_1m: 500.0,
            }],
        }],
    };
    let store = Store::connect(&cfg.database_url).await.unwrap();
    let state = Arc::new(AppState::new(cfg, store).unwrap());
    build_router(state)
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn test_multi_tenant_virtual_key_quota_and_isolation() {
    let upstream_url = spawn_mock_upstream().await;
    let app = make_test_app(upstream_url).await;

    // 1. Health endpoint works without auth
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = body_json(resp).await;
    assert_eq!(h["status"], "healthy");

    // 2. Generate tenant-a virtual key with $1.00 max budget and 10 RPM
    let gen_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/key/generate")
                .header("authorization", "Bearer sk-master-test-secret")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "tenant_id": "tenant-a",
                        "user_id": "alice@svc.plus",
                        "key_alias": "alice-prod",
                        "models": ["deepseek-chat"],
                        "max_budget": 1.0,
                        "rpm_limit": 10
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gen_a.status(), StatusCode::OK);
    let key_a_json = body_json(gen_a).await;
    let key_a = key_a_json["key"].as_str().unwrap().to_string();
    assert!(key_a.starts_with("sk-xw-"));

    // 3. Generate tenant-b virtual key
    let gen_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/key/generate")
                .header("authorization", "Bearer sk-master-test-secret")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "tenant_id": "tenant-b",
                        "user_id": "bob@svc.plus",
                        "max_budget": 5.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gen_b.status(), StatusCode::OK);
    let key_b = body_json(gen_b).await["key"].as_str().unwrap().to_string();

    // 4. Tenant A calls /v1/chat/completions -> succeeds and spends $1.00
    let chat_1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", format!("Bearer {key_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "model": "deepseek-chat",
                        "messages": [{"role": "user", "content": "hi"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat_1.status(), StatusCode::OK);
    let chat_1_body = body_json(chat_1).await;
    assert_eq!(chat_1_body["model"], "deepseek-v3");

    // 5. Tenant A's second call hits hard budget limit -> 429 insufficient_quota
    let chat_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", format!("Bearer {key_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "model": "deepseek-chat",
                        "messages": [{"role": "user", "content": "again"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat_2.status(), StatusCode::TOO_MANY_REQUESTS);
    let err_body = body_json(chat_2).await;
    assert_eq!(err_body["error"]["code"], "insufficient_quota");

    // 6. Tenant isolation: tenant B cannot inspect tenant A's spend logs or user info
    let cross_logs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/spend/logs?tenant_id=tenant-a")
                .header("authorization", format!("Bearer {key_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_logs.status(), StatusCode::FORBIDDEN);

    // 7. New-API compatibility /api/user/self reflects tenant A's zero remaining quota
    let self_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/user/self")
                .header("authorization", format!("Bearer {key_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_resp.status(), StatusCode::OK);
    let self_json = body_json(self_resp).await;
    assert_eq!(self_json["data"]["tenant_id"], "tenant-a");
    assert_eq!(self_json["data"]["quota"], 0);
    assert_eq!(self_json["data"]["used_quota"], 500000);
}

#[test]
fn test_join_upstream_url_avoids_duplicate_v1() {
    use litellm_rs::proxy::join_upstream_url;
    assert_eq!(
        join_upstream_url(
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "/v1/chat/completions"
        ),
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    );
    assert_eq!(
        join_upstream_url("https://api.openai.com/v1/", "/v1/chat/completions"),
        "https://api.openai.com/v1/chat/completions"
    );
    assert_eq!(
        join_upstream_url("https://api.deepseek.com", "/v1/chat/completions"),
        "https://api.deepseek.com/v1/chat/completions"
    );
    assert_eq!(
        join_upstream_url(
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "/v1/models"
        ),
        "https://generativelanguage.googleapis.com/v1beta/openai/models"
    );
}

#[tokio::test]
async fn test_live_model_discovery_ttl_cache_no_claude_and_fallback() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let mock_upstream = Router::new()
        .route(
            "/v1beta/openai/models",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "object": "list",
                        "data": [
                            { "id": "models/gemini-3.5-flash-lite" },
                            { "id": "models/gemini-4-neon" },
                            { "id": "models/gemini-4-carbon" },
                            { "id": "models/claude-sonnet-4-5" },
                            { "id": "anthropic/claude-opus" },
                            { "id": "aws-bedrock-claude" }
                        ]
                    }))
                }
            }),
        )
        .route(
            "/v1beta/openai/chat/completions",
            post(|Json(body): Json<Value>| async move {
                let model = body
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                Json(json!({
                    "id": "chatcmpl-live",
                    "object": "chat.completion",
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "ok" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20 }
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_upstream).await.unwrap();
    });

    let cfg = AppConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        database_url: "sqlite::memory:".to_string(),
        master_key: "sk-master-live".to_string(),
        request_timeout_secs: 10,
        upstreams: vec![
            UpstreamConfig {
                id: "google-aistudio".to_string(),
                kind: UpstreamKind::Openai,
                base_url: format!("http://{addr}/v1beta/openai"),
                api_key: Some("fake-key".to_string()),
                api_key_env: None,
                priority: 10,
                enabled: true,
                discover_models: true,
                default_input_cost_per_1m: 0.3,
                default_output_cost_per_1m: 2.5,
                models: vec![ModelPricing {
                    id: "gemini-3.5-flash-lite".to_string(),
                    upstream_model: Some("gemini-3.5-flash-lite".to_string()),
                    input_cost_per_1m: 0.1,
                    output_cost_per_1m: 0.4,
                }],
            },
            // Unreachable upstream must gracefully fall back to its configured static model
            UpstreamConfig {
                id: "fallback-upstream".to_string(),
                kind: UpstreamKind::Openai,
                base_url: "http://127.0.0.1:1/v1".to_string(),
                api_key: None,
                api_key_env: None,
                priority: 20,
                enabled: true,
                discover_models: true,
                default_input_cost_per_1m: 0.5,
                default_output_cost_per_1m: 1.5,
                models: vec![ModelPricing {
                    id: "static-fallback-model".to_string(),
                    upstream_model: None,
                    input_cost_per_1m: 0.5,
                    output_cost_per_1m: 1.5,
                }],
            },
        ],
    };
    let store = Store::connect(&cfg.database_url).await.unwrap();
    let state = Arc::new(AppState::new(cfg, store).unwrap());
    let app = build_router(state);

    // 1. First /v1/models call fetches live models, strips models/ prefix, filters Claude/Anthropic, keeps fallback
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/models")
                .header("authorization", "Bearer sk-master-live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = body_json(resp1).await;
    let ids: Vec<String> = body1["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&"gemini-3.5-flash-lite".to_string()));
    assert!(ids.contains(&"gemini-4-neon".to_string()));
    assert!(ids.contains(&"gemini-4-carbon".to_string()));
    assert!(ids.contains(&"static-fallback-model".to_string()));
    assert!(!ids.iter().any(|id| id.contains("claude") || id.contains("anthropic") || id.contains("bedrock")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Second /v1/models call hits TTL cache (still 1 upstream fetch)
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/models")
                .header("authorization", "Bearer sk-master-live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Dynamically discovered model can be invoked via /v1/chat/completions
    let chat = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer sk-master-live")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "model": "gemini-4-neon",
                        "messages": [{"role": "user", "content": "ping"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat.status(), StatusCode::OK);
    assert_eq!(body_json(chat).await["model"], "gemini-4-neon");

    // 4. Disallowed Claude model is blocked with 403 even with master key
    let blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer sk-master-live")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "model": "claude-sonnet-4-5",
                        "messages": [{"role": "user", "content": "ping"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    let blocked_bedrock = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer sk-master-live")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "model": "aws-bedrock-claude",
                        "messages": [{"role": "user", "content": "ping"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_bedrock.status(), StatusCode::FORBIDDEN);
}
