use crate::proxy::{CallerIdentity, authenticate, error_json};
use crate::store::{CreateVirtualKeyInput, UpdateVirtualKeyInput, VirtualKeyRecord, hash_key};
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub async fn health(State(state): State<Arc<AppState>>) -> Response {
    Json(json!({
        "status": "healthy",
        "service": "litellm-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "upstreams": state.config.upstreams.iter().filter(|u| u.enabled).count()
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct GenerateKeyRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub key_alias: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub max_budget: Option<f64>,
    #[serde(default)]
    pub daily_budget: Option<f64>,
    #[serde(default)]
    pub rpm_limit: Option<i64>,
    #[serde(default)]
    pub tpm_limit: Option<i64>,
    #[serde(default)]
    pub duration_hours: Option<i64>,
}

pub async fn key_generate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<GenerateKeyRequest>,
) -> Response {
    match authenticate(&state, &headers).await {
        Ok(CallerIdentity::Master) => {}
        Ok(CallerIdentity::VirtualKey(_)) => {
            return error_json(
                StatusCode::FORBIDDEN,
                "master_key_required",
                "only LITELLM_MASTER_KEY can generate virtual keys",
            );
        }
        Err(resp) => return resp,
    }

    let tenant_id = req
        .tenant_id
        .or_else(|| req.user_id.clone())
        .unwrap_or_else(|| "default".to_string());
    let user_id = req.user_id.unwrap_or_else(|| tenant_id.clone());
    let expires_at = req
        .duration_hours
        .filter(|&h| h > 0)
        .map(|h| Utc::now() + Duration::hours(h));

    match state
        .store
        .create_virtual_key(CreateVirtualKeyInput {
            tenant_id,
            user_id,
            key_alias: req.key_alias,
            models: req.models,
            max_budget_usd: req.max_budget,
            daily_budget_usd: req.daily_budget,
            rpm_limit: req.rpm_limit,
            tpm_limit: req.tpm_limit,
            expires_at,
        })
        .await
    {
        Ok((raw_key, rec)) => Json(json!({
            "key": raw_key,
            "key_name": rec.key_prefix,
            "key_hash": rec.key_hash,
            "tenant_id": rec.tenant_id,
            "user_id": rec.user_id,
            "key_alias": rec.key_alias,
            "models": rec.models,
            "max_budget": rec.max_budget_usd,
            "daily_budget": rec.daily_budget_usd,
            "rpm_limit": rec.rpm_limit,
            "tpm_limit": rec.tpm_limit,
            "expires": rec.expires_at
        }))
        .into_response(),
        Err(e) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            &format!("failed to create virtual key: {e}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct KeyInfoQuery {
    #[serde(default)]
    pub key: Option<String>,
}

pub async fn key_info(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<KeyInfoQuery>,
) -> Response {
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let target: VirtualKeyRecord = match caller {
        CallerIdentity::VirtualKey(vk) => {
            if let Some(ref req_key) = q.key {
                let req_hash = if req_key.len() == 64 && req_key.chars().all(|c| c.is_ascii_hexdigit()) {
                    req_key.clone()
                } else {
                    hash_key(req_key)
                };
                if req_hash != vk.key_hash {
                    return error_json(
                        StatusCode::FORBIDDEN,
                        "tenant_isolation_violation",
                        "virtual keys can only inspect their own metadata",
                    );
                }
            }
            *vk
        }
        CallerIdentity::Master => {
            let Some(ref req_key) = q.key else {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "master key must pass ?key=<raw_or_hash>",
                );
            };
            let req_hash = if req_key.len() == 64 && req_key.chars().all(|c| c.is_ascii_hexdigit()) {
                req_key.clone()
            } else {
                hash_key(req_key)
            };
            match state.store.get_key_by_hash(&req_hash).await {
                Ok(Some(rec)) => rec,
                Ok(None) => return error_json(StatusCode::NOT_FOUND, "key_not_found", "virtual key not found"),
                Err(e) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error", &e.to_string()),
            }
        }
    };

    let today = Utc::now().format("%Y-%m-%d").to_string();
    Json(json!({
        "key": target.key_prefix,
        "info": {
            "key_hash": target.key_hash,
            "key_alias": target.key_alias,
            "tenant_id": target.tenant_id,
            "user_id": target.user_id,
            "models": target.models,
            "spend": target.spend_usd,
            "daily_spend": target.effective_daily_spend(&today),
            "max_budget": target.max_budget_usd,
            "daily_budget": target.daily_budget_usd,
            "rpm_limit": target.rpm_limit,
            "tpm_limit": target.tpm_limit,
            "enabled": target.enabled,
            "expires": target.expires_at
        }
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct UpdateKeyRequest {
    pub key: String,
    #[serde(default)]
    pub key_alias: Option<String>,
    #[serde(default)]
    pub models: Option<Vec<String>>,
    #[serde(default)]
    pub max_budget: Option<f64>,
    #[serde(default)]
    pub daily_budget: Option<f64>,
    #[serde(default)]
    pub rpm_limit: Option<i64>,
    #[serde(default)]
    pub tpm_limit: Option<i64>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

pub async fn key_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateKeyRequest>,
) -> Response {
    match authenticate(&state, &headers).await {
        Ok(CallerIdentity::Master) => {}
        Ok(CallerIdentity::VirtualKey(_)) => {
            return error_json(StatusCode::FORBIDDEN, "master_key_required", "master key required");
        }
        Err(resp) => return resp,
    }
    let key_hash = if req.key.len() == 64 && req.key.chars().all(|c| c.is_ascii_hexdigit()) {
        req.key
    } else {
        hash_key(&req.key)
    };
    match state
        .store
        .update_virtual_key(UpdateVirtualKeyInput {
            key_hash,
            key_alias: req.key_alias,
            models: req.models,
            max_budget_usd: req.max_budget,
            daily_budget_usd: req.daily_budget,
            rpm_limit: req.rpm_limit,
            tpm_limit: req.tpm_limit,
            enabled: req.enabled,
        })
        .await
    {
        Ok(rec) => Json(json!({ "status": "updated", "key_hash": rec.key_hash, "enabled": rec.enabled })).into_response(),
        Err(e) => error_json(StatusCode::NOT_FOUND, "key_not_found", &e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
pub struct DeleteKeyRequest {
    pub keys: Vec<String>,
}

pub async fn key_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DeleteKeyRequest>,
) -> Response {
    match authenticate(&state, &headers).await {
        Ok(CallerIdentity::Master) => {}
        Ok(CallerIdentity::VirtualKey(_)) => {
            return error_json(StatusCode::FORBIDDEN, "master_key_required", "master key required");
        }
        Err(resp) => return resp,
    }
    let mut deleted = Vec::new();
    for k in req.keys {
        let h = if k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()) {
            k
        } else {
            hash_key(&k)
        };
        if state.store.delete_virtual_key(&h).await.unwrap_or(false) {
            deleted.push(h);
        }
    }
    Json(json!({ "deleted_keys": deleted })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct UserInfoQuery {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

pub async fn user_info(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<UserInfoQuery>,
) -> Response {
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let tenant_id = match caller {
        CallerIdentity::VirtualKey(vk) => {
            if let Some(req_t) = q.tenant_id.or(q.user_id)
                && req_t != vk.tenant_id && req_t != vk.user_id {
                    return error_json(
                        StatusCode::FORBIDDEN,
                        "tenant_isolation_violation",
                        "cannot read another tenant's user info",
                    );
                }
            vk.tenant_id
        }
        CallerIdentity::Master => q
            .tenant_id
            .or(q.user_id)
            .unwrap_or_else(|| "default".to_string()),
    };

    let keys = match state.store.list_keys_for_tenant(&tenant_id).await {
        Ok(k) => k,
        Err(e) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error", &e.to_string()),
    };

    let today = Utc::now().format("%Y-%m-%d").to_string();
    let total_spend: f64 = keys.iter().map(|k| k.spend_usd).sum();
    let daily_spend: f64 = keys.iter().map(|k| k.effective_daily_spend(&today)).sum();
    let total_budget: Option<f64> = keys.iter().filter_map(|k| k.max_budget_usd).reduce(|a, b| a + b);

    let key_summaries: Vec<_> = keys
        .iter()
        .map(|k| {
            json!({
                "key_prefix": k.key_prefix,
                "key_alias": k.key_alias,
                "models": k.models,
                "spend": k.spend_usd,
                "max_budget": k.max_budget_usd,
                "daily_budget": k.daily_budget_usd,
                "enabled": k.enabled
            })
        })
        .collect();

    Json(json!({
        "user_id": tenant_id,
        "tenant_id": tenant_id,
        "user_info": {
            "spend": total_spend,
            "daily_spend": daily_spend,
            "max_budget": total_budget
        },
        "keys": key_summaries
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct SpendLogsQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    50
}

pub async fn spend_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SpendLogsQuery>,
) -> Response {
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let filter_tenant = match caller {
        CallerIdentity::VirtualKey(vk) => {
            if let Some(ref req_t) = q.tenant_id
                && req_t != &vk.tenant_id {
                    return error_json(
                        StatusCode::FORBIDDEN,
                        "tenant_isolation_violation",
                        "cannot read spend logs of another tenant",
                    );
                }
            Some(vk.tenant_id)
        }
        CallerIdentity::Master => q.tenant_id,
    };

    match state
        .store
        .list_spend_logs(filter_tenant.as_deref(), q.limit)
        .await
    {
        Ok(logs) => Json(logs).into_response(),
        Err(e) => error_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error", &e.to_string()),
    }
}

/// New-API / Sub2API compatibility subset: GET /api/status
pub async fn newapi_status(State(state): State<Arc<AppState>>) -> Response {
    Json(json!({
        "success": true,
        "message": "",
        "data": {
            "version": env!("CARGO_PKG_VERSION"),
            "system_name": "litellm-rs",
            "quota_per_unit": 500000,
            "display_in_currency": true,
            "upstreams": state.config.upstreams.iter().filter(|u| u.enabled).count()
        }
    }))
    .into_response()
}

/// New-API / Sub2API compatibility subset: GET /api/user/self
pub async fn newapi_user_self(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    const QUOTA_PER_USD: f64 = 500_000.0;
    match caller {
        CallerIdentity::VirtualKey(vk) => {
            let used = (vk.spend_usd * QUOTA_PER_USD) as i64;
            let remaining = vk
                .max_budget_usd
                .map(|b| ((b - vk.spend_usd).max(0.0) * QUOTA_PER_USD) as i64)
                .unwrap_or(i64::MAX / 2);
            Json(json!({
                "success": true,
                "message": "",
                "data": {
                    "id": vk.id,
                    "username": vk.user_id,
                    "tenant_id": vk.tenant_id,
                    "quota": remaining,
                    "used_quota": used,
                    "unlimited_quota": vk.max_budget_usd.is_none()
                }
            }))
            .into_response()
        }
        CallerIdentity::Master => Json(json!({
            "success": true,
            "message": "",
            "data": {
                "username": "master",
                "tenant_id": "admin",
                "unlimited_quota": true
            }
        }))
        .into_response(),
    }
}
