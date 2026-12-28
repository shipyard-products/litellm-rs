use crate::config::{ModelPricing, UpstreamConfig, UpstreamKind};
use crate::quota::RateLimitDecision;
use crate::store::{SpendLogRecord, VirtualKeyRecord, hash_key};
use crate::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use uuid::Uuid;

const DISCOVERY_TIMEOUT_SECS: u64 = 10;

/// Strict No Claude policy filter: reject any Claude / Anthropic / Bedrock-Claude model IDs.
pub fn is_disallowed_model_id(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    lower.contains("claude") || lower.contains("anthropic") || lower.contains("bedrock")
}

/// Normalize upstream model IDs (e.g. Google AI Studio returns `models/gemini-...`).
pub fn normalize_model_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("models/").unwrap_or(trimmed).trim();
    if stripped.is_empty() || is_disallowed_model_id(stripped) {
        return None;
    }
    Some(stripped.to_string())
}

#[derive(Clone)]
struct CachedUpstreamModels {
    fetched_at: Instant,
    models: Vec<String>,
}

/// Short-TTL cache for live upstream `/models` discovery.
#[derive(Clone)]
pub struct ModelCatalogCache {
    ttl: Duration,
    entries: Arc<RwLock<HashMap<String, CachedUpstreamModels>>>,
}

impl ModelCatalogCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn get_or_fetch(&self, http: &reqwest::Client, upstream: &UpstreamConfig) -> Vec<String> {
        if !upstream.enabled || !upstream.discover_models {
            return Vec::new();
        }
        {
            let guard = self.entries.read().await;
            if let Some(entry) = guard.get(&upstream.id)
                && entry.fetched_at.elapsed() < self.ttl
            {
                return entry.models.clone();
            }
        }

        let fetched = fetch_upstream_models(http, upstream).await;
        let mut guard = self.entries.write().await;
        match fetched {
            Ok(models) => {
                guard.insert(
                    upstream.id.clone(),
                    CachedUpstreamModels {
                        fetched_at: Instant::now(),
                        models: models.clone(),
                    },
                );
                models
            }
            Err(err) => {
                tracing::warn!(
                    upstream_id = %upstream.id,
                    error = %err,
                    "upstream live model discovery failed; falling back to cached/configured models"
                );
                if let Some(stale) = guard.get(&upstream.id) {
                    stale.models.clone()
                } else {
                    Vec::new()
                }
            }
        }
    }

    pub async fn contains_discovered(&self, upstream_id: &str, model: &str) -> bool {
        let guard = self.entries.read().await;
        guard
            .get(upstream_id)
            .map(|entry| entry.models.iter().any(|m| m == model))
            .unwrap_or(false)
    }
}

async fn fetch_upstream_models(
    http: &reqwest::Client,
    upstream: &UpstreamConfig,
) -> Result<Vec<String>, String> {
    if upstream.kind == UpstreamKind::Anthropic {
        return Ok(Vec::new());
    }
    let url = join_upstream_url(&upstream.base_url, "/v1/models");
    let mut req = http
        .get(&url)
        .timeout(Duration::from_secs(DISCOVERY_TIMEOUT_SECS));
    if let Some(key) = upstream.resolve_api_key() {
        req = req.bearer_auth(key);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("request error: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let payload: Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid JSON: {e}"))?;

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(items) = payload.get("data").and_then(|v| v.as_array()) {
        for item in items {
            if let Some(raw_id) = item.get("id").and_then(|v| v.as_str())
                && let Some(id) = normalize_model_id(raw_id)
                && seen.insert(id.clone())
            {
                out.push(id);
            }
        }
    } else if let Some(items) = payload.get("models").and_then(|v| v.as_array()) {
        for item in items {
            let raw_id = item
                .get("id")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str());
            if let Some(raw) = raw_id
                && let Some(id) = normalize_model_id(raw)
                && seen.insert(id.clone())
            {
                out.push(id);
            }
        }
    }
    Ok(out)
}

pub enum CallerIdentity {
    Master,
    VirtualKey(Box<VirtualKeyRecord>),
}

pub fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some(tok) = trimmed.strip_prefix("Bearer ").or_else(|| trimmed.strip_prefix("bearer ")) {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(api_key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let t = api_key.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    None
}

pub async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<CallerIdentity, Response> {
    let Some(token) = extract_bearer(headers) else {
        return Err(error_json(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "missing Authorization Bearer token or x-api-key header",
        ));
    };
    if token == state.config.master_key {
        return Ok(CallerIdentity::Master);
    }
    let key_hash = hash_key(&token);
    match state.store.get_key_by_hash(&key_hash).await {
        Ok(Some(rec)) => {
            if !rec.enabled {
                return Err(error_json(
                    StatusCode::FORBIDDEN,
                    "key_disabled",
                    "virtual key is disabled",
                ));
            }
            if rec.is_expired(Utc::now()) {
                return Err(error_json(
                    StatusCode::UNAUTHORIZED,
                    "key_expired",
                    "virtual key has expired",
                ));
            }
            Ok(CallerIdentity::VirtualKey(Box::new(rec)))
        }
        Ok(None) => Err(error_json(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "invalid virtual key",
        )),
        Err(e) => Err(error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            &format!("auth lookup failed: {e}"),
        )),
    }
}

pub fn error_json(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "message": message,
                "type": code,
                "code": code
            }
        })),
    )
        .into_response()
}

pub async fn list_models(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let mut seen = BTreeSet::new();
    let mut data = Vec::new();

    // Sort enabled upstreams by priority so primary upstreams claim overlapping model IDs first.
    let mut upstreams: Vec<&UpstreamConfig> = state
        .config
        .upstreams
        .iter()
        .filter(|u| u.enabled && u.kind != UpstreamKind::Anthropic)
        .collect();
    upstreams.sort_by_key(|u| u.priority);

    for u in upstreams {
        // Configured models first (preserves curated ordering and guaranteed fallback on upstream error).
        let mut candidate_ids: Vec<String> = u
            .models
            .iter()
            .filter_map(|m| normalize_model_id(&m.id))
            .collect();

        // Merge live upstream `/models` discovery (TTL-cached, No Claude filtered).
        if u.discover_models {
            let discovered = state.model_cache.get_or_fetch(&state.http, u).await;
            candidate_ids.extend(discovered);
        }

        for id in candidate_ids {
            if let CallerIdentity::VirtualKey(ref vk) = caller
                && !vk.allows_model(&id)
            {
                continue;
            }
            if seen.insert(id.clone()) {
                data.push(json!({
                    "id": id,
                    "object": "model",
                    "owned_by": format!("{:?}", u.kind).to_lowercase(),
                    "litellm_provider": u.id
                }));
            }
        }
    }

    Json(json!({
        "object": "list",
        "data": data
    }))
    .into_response()
}

fn check_quota_and_rate(
    state: &AppState,
    vk: &VirtualKeyRecord,
    model: &str,
) -> Result<(), Response> {
    if !vk.allows_model(model) {
        return Err(error_json(
            StatusCode::FORBIDDEN,
            "model_not_allowed",
            &format!("model '{model}' is not permitted for this tenant virtual key"),
        ));
    }
    if let Some(max_b) = vk.max_budget_usd
        && vk.spend_usd >= max_b {
            return Err(error_json(
                StatusCode::TOO_MANY_REQUESTS,
                "insufficient_quota",
                &format!(
                    "tenant total budget exceeded ({:.4} / {:.4} USD)",
                    vk.spend_usd, max_b
                ),
            ));
        }
    let today = Utc::now().format("%Y-%m-%d").to_string();
    let daily = vk.effective_daily_spend(&today);
    if let Some(daily_b) = vk.daily_budget_usd
        && daily >= daily_b {
            return Err(error_json(
                StatusCode::TOO_MANY_REQUESTS,
                "insufficient_quota",
                &format!(
                    "tenant daily budget exceeded ({:.4} / {:.4} USD)",
                    daily, daily_b
                ),
            ));
        }
    match state
        .limiter
        .check_and_record_request(&vk.key_hash, vk.rpm_limit, vk.tpm_limit)
    {
        RateLimitDecision::Allowed => Ok(()),
        RateLimitDecision::RpmExceeded { limit } => Err(error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            &format!("tenant RPM limit exceeded ({limit} req/min)"),
        )),
        RateLimitDecision::TpmExceeded { limit } => Err(error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            &format!("tenant TPM limit exceeded ({limit} tokens/min)"),
        )),
    }
}

async fn resolve_candidates<'a>(
    state: &'a AppState,
    model: &str,
    anthropic_only: bool,
) -> Vec<(&'a UpstreamConfig, ModelPricing)> {
    if is_disallowed_model_id(model) {
        return Vec::new();
    }
    let mut matches: Vec<(&UpstreamConfig, ModelPricing)> = state
        .config
        .upstreams
        .iter()
        .filter(|u| u.enabled && u.kind != UpstreamKind::Anthropic)
        .filter(|u| !anthropic_only || u.kind == UpstreamKind::NewApi || u.kind == UpstreamKind::Sub2api)
        .filter_map(|u| {
            u.models
                .iter()
                .find(|m| m.id == model)
                .map(|m| (u, m.clone()))
        })
        .collect();

    if matches.is_empty() && !anthropic_only {
        let mut upstreams: Vec<&UpstreamConfig> = state
            .config
            .upstreams
            .iter()
            .filter(|u| u.enabled && u.discover_models && u.kind != UpstreamKind::Anthropic)
            .collect();
        upstreams.sort_by_key(|u| u.priority);

        for u in upstreams {
            let mut found = state.model_cache.contains_discovered(&u.id, model).await;
            if !found {
                let refreshed = state.model_cache.get_or_fetch(&state.http, u).await;
                found = refreshed.iter().any(|m| m == model);
            }
            if found {
                matches.push((
                    u,
                    ModelPricing {
                        id: model.to_string(),
                        upstream_model: Some(model.to_string()),
                        input_cost_per_1m: u.default_input_cost_per_1m,
                        output_cost_per_1m: u.default_output_cost_per_1m,
                    },
                ));
            }
        }
    }

    matches.sort_by_key(|(u, _)| u.priority);
    matches
}

fn compute_cost(pricing: &ModelPricing, prompt_tokens: i64, completion_tokens: i64) -> f64 {
    let in_cost = (prompt_tokens.max(0) as f64 / 1_000_000.0) * pricing.input_cost_per_1m;
    let out_cost = (completion_tokens.max(0) as f64 / 1_000_000.0) * pricing.output_cost_per_1m;
    in_cost + out_cost
}

pub async fn chat_completions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> Response {
    proxy_completion(state, headers, &mut payload, "/v1/chat/completions", false).await
}

pub async fn anthropic_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> Response {
    proxy_completion(state, headers, &mut payload, "/v1/messages", true).await
}

async fn proxy_completion(
    state: Arc<AppState>,
    headers: HeaderMap,
    payload: &mut Value,
    endpoint_path: &str,
    anthropic_mode: bool,
) -> Response {
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let Some(model) = payload.get("model").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
        return error_json(StatusCode::BAD_REQUEST, "invalid_request", "missing 'model' field");
    };

    if is_disallowed_model_id(&model) {
        return error_json(
            StatusCode::FORBIDDEN,
            "model_disallowed",
            &format!("model '{model}' is blocked by gateway policy"),
        );
    }

    if let CallerIdentity::VirtualKey(ref vk) = caller
        && let Err(resp) = check_quota_and_rate(&state, vk, &model) {
            return resp;
        }

    let candidates = resolve_candidates(&state, &model, anthropic_mode).await;
    if candidates.is_empty() {
        return error_json(
            StatusCode::BAD_REQUEST,
            "model_not_found",
            &format!("no enabled upstream configured for model '{model}'"),
        );
    }

    let is_stream = payload
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if is_stream && !anthropic_mode
        && let Some(obj) = payload.as_object_mut() {
            obj.entry("stream_options")
                .or_insert_with(|| json!({ "include_usage": true }));
        }

    let request_id = Uuid::new_v4().to_string();
    let started = Instant::now();

    let mut last_err_status = StatusCode::BAD_GATEWAY;
    let mut last_err_msg = "all upstream providers failed".to_string();

    for (upstream, pricing) in candidates {
        let mut req_body = payload.clone();
        if let Some(ref mapped) = pricing.upstream_model
            && let Some(obj) = req_body.as_object_mut() {
                obj.insert("model".to_string(), Value::String(mapped.clone()));
            }
        let url = join_upstream_url(&upstream.base_url, endpoint_path);

        let mut req = state.http.post(&url).json(&req_body);
        if let Some(key) = upstream.resolve_api_key() {
            if anthropic_mode && upstream.kind == UpstreamKind::Anthropic {
                req = req
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01");
            } else {
                req = req.bearer_auth(key);
            }
        }

        let upstream_resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_err_status = StatusCode::BAD_GATEWAY;
                last_err_msg = format!("upstream '{}' transport error: {e}", upstream.id);
                continue;
            }
        };

        let status = StatusCode::from_u16(upstream_resp.status().as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY);

        // Failover to next upstream on 5xx / 429
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            last_err_status = status;
            last_err_msg = format!("upstream '{}' returned HTTP {}", upstream.id, status.as_u16());
            continue;
        }

        let (key_hash, tenant_id, user_id) = match &caller {
            CallerIdentity::Master => ("master".to_string(), "admin".to_string(), "master".to_string()),
            CallerIdentity::VirtualKey(vk) => (vk.key_hash.clone(), vk.tenant_id.clone(), vk.user_id.clone()),
        };

        if is_stream && status.is_success() {
            let content_type = upstream_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("text/event-stream")
                .to_string();

            let state_clone = Arc::clone(&state);
            let pricing_clone = pricing.clone();
            let upstream_id = upstream.id.clone();
            let model_clone = model.clone();
            let req_id_clone = request_id.clone();
            let stream = upstream_resp.bytes_stream();

            let mapped_stream = async_stream_meter(
                stream,
                state_clone,
                key_hash,
                tenant_id,
                user_id,
                model_clone,
                upstream_id,
                pricing_clone,
                req_id_clone,
                started,
                status.as_u16() as i32,
            );

            return Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                .header("x-litellm-request-id", request_id)
                .body(Body::from_stream(mapped_stream))
                .unwrap_or_else(|_| error_json(StatusCode::INTERNAL_SERVER_ERROR, "stream_error", "failed to build stream response"));
        }

        let resp_bytes = match upstream_resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return error_json(
                    StatusCode::BAD_GATEWAY,
                    "upstream_read_error",
                    &format!("failed to read upstream response: {e}"),
                );
            }
        };

        let (prompt_tokens, completion_tokens, total_tokens) = extract_usage_from_json(&resp_bytes);
        let cost = compute_cost(&pricing, prompt_tokens, completion_tokens);
        state
            .limiter
            .record_tokens(&key_hash, total_tokens.max(0) as u64);

        let log = SpendLogRecord {
            id: Uuid::new_v4().to_string(),
            request_id: request_id.clone(),
            key_hash,
            tenant_id,
            user_id,
            model: model.clone(),
            upstream_id: upstream.id.clone(),
            prompt_tokens,
            completion_tokens,
            total_tokens,
            cost_usd: cost,
            status_code: status.as_u16() as i32,
            latency_ms: started.elapsed().as_millis() as i64,
            created_at: Utc::now(),
        };
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let _ = state.store.record_spend(&log, &today).await;

        return Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-litellm-request-id", request_id)
            .body(Body::from(resp_bytes))
            .unwrap_or_else(|_| error_json(StatusCode::INTERNAL_SERVER_ERROR, "response_error", "failed to build response"));
    }

    error_json(last_err_status, "upstream_unavailable", &last_err_msg)
}

pub fn join_upstream_url(base_url: &str, endpoint_path: &str) -> String {
    let base = base_url.trim_end_matches('/');
    if (base.ends_with("/v1") || base.ends_with("/v1beta/openai") || base.ends_with("/openai"))
        && let Some(stripped) = endpoint_path.strip_prefix("/v1")
    {
        return format!("{base}{stripped}");
    }
    format!("{base}{endpoint_path}")
}

fn extract_usage_from_json(body: &[u8]) -> (i64, i64, i64) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (0, 0, 0);
    };
    extract_usage_from_value(&val)
}

fn extract_usage_from_value(val: &Value) -> (i64, i64, i64) {
    if let Some(usage) = val.get("usage") {
        let p = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let c = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let t = usage
            .get("total_tokens")
            .and_then(|v| v.as_i64())
            .unwrap_or(p + c);
        return (p, c, t);
    }
    (0, 0, 0)
}

#[allow(clippy::too_many_arguments)]
fn async_stream_meter<S>(
    mut upstream: S,
    state: Arc<AppState>,
    key_hash: String,
    tenant_id: String,
    user_id: String,
    model: String,
    upstream_id: String,
    pricing: ModelPricing,
    request_id: String,
    started: Instant,
    status_code: i32,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    tokio::spawn(async move {
        let mut prompt_tokens = 0i64;
        let mut completion_tokens = 0i64;
        let mut total_tokens = 0i64;
        let mut tail_buf = String::new();

        while let Some(item) = upstream.next().await {
            match item {
                Ok(chunk) => {
                    if let Ok(s) = std::str::from_utf8(&chunk) {
                        tail_buf.push_str(s);
                        for line in tail_buf.split('\n') {
                            let l = line.trim();
                            if let Some(json_part) = l.strip_prefix("data: ")
                                && json_part != "[DONE]"
                                    && let Ok(val) = serde_json::from_str::<Value>(json_part) {
                                        let (p, c, t) = extract_usage_from_value(&val);
                                        if t > 0 || p > 0 || c > 0 {
                                            prompt_tokens = p;
                                            completion_tokens = c;
                                            total_tokens = if t > 0 { t } else { p + c };
                                        }
                                    }
                        }
                        if tail_buf.len() > 8192 {
                            let keep_from = tail_buf.len() - 2048;
                            tail_buf = tail_buf[keep_from..].to_string();
                        }
                    }
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }

        let cost = compute_cost(&pricing, prompt_tokens, completion_tokens);
        state
            .limiter
            .record_tokens(&key_hash, total_tokens.max(0) as u64);
        let log = SpendLogRecord {
            id: Uuid::new_v4().to_string(),
            request_id,
            key_hash,
            tenant_id,
            user_id,
            model,
            upstream_id,
            prompt_tokens,
            completion_tokens,
            total_tokens,
            cost_usd: cost,
            status_code,
            latency_ms: started.elapsed().as_millis() as i64,
            created_at: Utc::now(),
        };
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let _ = state.store.record_spend(&log, &today).await;
    });

    futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    })
}
