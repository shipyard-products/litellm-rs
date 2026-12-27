use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row, SqlitePool};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("key not found")]
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualKeyRecord {
    pub id: String,
    pub key_hash: String,
    pub key_prefix: String,
    pub tenant_id: String,
    pub user_id: String,
    pub key_alias: Option<String>,
    pub models: Vec<String>,
    pub max_budget_usd: Option<f64>,
    pub daily_budget_usd: Option<f64>,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub spend_usd: f64,
    pub daily_spend_usd: f64,
    pub daily_reset_date: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl VirtualKeyRecord {
    pub fn allows_model(&self, model: &str) -> bool {
        self.models.is_empty() || self.models.iter().any(|m| m == "*" || m == model)
    }

    pub fn effective_daily_spend(&self, today_utc: &str) -> f64 {
        if self.daily_reset_date == today_utc {
            self.daily_spend_usd
        } else {
            0.0
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.map(|e| now >= e).unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct CreateVirtualKeyInput {
    pub tenant_id: String,
    pub user_id: String,
    pub key_alias: Option<String>,
    pub models: Vec<String>,
    pub max_budget_usd: Option<f64>,
    pub daily_budget_usd: Option<f64>,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct UpdateVirtualKeyInput {
    pub key_hash: String,
    pub key_alias: Option<String>,
    pub models: Option<Vec<String>>,
    pub max_budget_usd: Option<f64>,
    pub daily_budget_usd: Option<f64>,
    pub rpm_limit: Option<i64>,
    pub tpm_limit: Option<i64>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendLogRecord {
    pub id: String,
    pub request_id: String,
    pub key_hash: String,
    pub tenant_id: String,
    pub user_id: String,
    pub model: String,
    pub upstream_id: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
    pub cost_usd: f64,
    pub status_code: i32,
    pub latency_ms: i64,
    pub created_at: DateTime<Utc>,
}

pub fn hash_key(raw_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_key.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn generate_virtual_key() -> String {
    format!(
        "sk-xw-{}{}",
        Uuid::new_v4().simple(),
        &Uuid::new_v4().simple().to_string()[..12]
    )
}

#[derive(Clone)]
enum DbPool {
    Postgres(PgPool),
    Sqlite(SqlitePool),
}

#[derive(Clone)]
pub struct Store {
    pool: DbPool,
}

impl Store {
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let pool = if database_url.starts_with("postgres://")
            || database_url.starts_with("postgresql://")
        {
            DbPool::Postgres(PgPool::connect(database_url).await?)
        } else {
            DbPool::Sqlite(SqlitePool::connect(database_url).await?)
        };
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> Result<(), StoreError> {
        let create_keys = r#"
CREATE TABLE IF NOT EXISTS virtual_keys (
    id TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    key_alias TEXT,
    models_json TEXT NOT NULL,
    max_budget_usd DOUBLE PRECISION,
    daily_budget_usd DOUBLE PRECISION,
    rpm_limit BIGINT,
    tpm_limit BIGINT,
    spend_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    daily_spend_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    daily_reset_date TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TEXT NOT NULL,
    expires_at TEXT
);
"#;
        let create_logs = r#"
CREATE TABLE IF NOT EXISTS spend_logs (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    model TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    prompt_tokens BIGINT NOT NULL DEFAULT 0,
    completion_tokens BIGINT NOT NULL DEFAULT 0,
    total_tokens BIGINT NOT NULL DEFAULT 0,
    cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    status_code INTEGER NOT NULL,
    latency_ms BIGINT NOT NULL,
    created_at TEXT NOT NULL
);
"#;
        let idx1 = "CREATE INDEX IF NOT EXISTS idx_virtual_keys_tenant ON virtual_keys(tenant_id);";
        let idx2 = "CREATE INDEX IF NOT EXISTS idx_spend_logs_tenant_created ON spend_logs(tenant_id, created_at);";

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(create_keys).execute(p).await?;
                sqlx::query(create_logs).execute(p).await?;
                sqlx::query(idx1).execute(p).await?;
                sqlx::query(idx2).execute(p).await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(create_keys).execute(p).await?;
                sqlx::query(create_logs).execute(p).await?;
                sqlx::query(idx1).execute(p).await?;
                sqlx::query(idx2).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn create_virtual_key(
        &self,
        input: CreateVirtualKeyInput,
    ) -> Result<(String, VirtualKeyRecord), StoreError> {
        let raw_key = generate_virtual_key();
        let key_hash = hash_key(&raw_key);
        let key_prefix = format!("{}...", &raw_key[..12]);
        let now = Utc::now();
        let today = now.format("%Y-%m-%d").to_string();
        let models = if input.models.is_empty() {
            vec!["*".to_string()]
        } else {
            input.models
        };
        let models_json = serde_json::to_string(&models).unwrap_or_else(|_| "[\"*\"]".to_string());
        let record = VirtualKeyRecord {
            id: Uuid::new_v4().to_string(),
            key_hash: key_hash.clone(),
            key_prefix: key_prefix.clone(),
            tenant_id: input.tenant_id,
            user_id: input.user_id,
            key_alias: input.key_alias,
            models,
            max_budget_usd: input.max_budget_usd,
            daily_budget_usd: input.daily_budget_usd,
            rpm_limit: input.rpm_limit,
            tpm_limit: input.tpm_limit,
            spend_usd: 0.0,
            daily_spend_usd: 0.0,
            daily_reset_date: today,
            enabled: true,
            created_at: now,
            expires_at: input.expires_at,
        };
        let created_str = record.created_at.to_rfc3339();
        let expires_str = record.expires_at.map(|e| e.to_rfc3339());

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(
                    r#"INSERT INTO virtual_keys
                    (id, key_hash, key_prefix, tenant_id, user_id, key_alias, models_json,
                     max_budget_usd, daily_budget_usd, rpm_limit, tpm_limit,
                     spend_usd, daily_spend_usd, daily_reset_date, enabled, created_at, expires_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)"#,
                )
                .bind(&record.id)
                .bind(&record.key_hash)
                .bind(&record.key_prefix)
                .bind(&record.tenant_id)
                .bind(&record.user_id)
                .bind(&record.key_alias)
                .bind(&models_json)
                .bind(record.max_budget_usd)
                .bind(record.daily_budget_usd)
                .bind(record.rpm_limit)
                .bind(record.tpm_limit)
                .bind(record.spend_usd)
                .bind(record.daily_spend_usd)
                .bind(&record.daily_reset_date)
                .bind(record.enabled)
                .bind(&created_str)
                .bind(&expires_str)
                .execute(p)
                .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(
                    r#"INSERT INTO virtual_keys
                    (id, key_hash, key_prefix, tenant_id, user_id, key_alias, models_json,
                     max_budget_usd, daily_budget_usd, rpm_limit, tpm_limit,
                     spend_usd, daily_spend_usd, daily_reset_date, enabled, created_at, expires_at)
                    VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)"#,
                )
                .bind(&record.id)
                .bind(&record.key_hash)
                .bind(&record.key_prefix)
                .bind(&record.tenant_id)
                .bind(&record.user_id)
                .bind(&record.key_alias)
                .bind(&models_json)
                .bind(record.max_budget_usd)
                .bind(record.daily_budget_usd)
                .bind(record.rpm_limit)
                .bind(record.tpm_limit)
                .bind(record.spend_usd)
                .bind(record.daily_spend_usd)
                .bind(&record.daily_reset_date)
                .bind(record.enabled)
                .bind(&created_str)
                .bind(&expires_str)
                .execute(p)
                .await?;
            }
        }
        Ok((raw_key, record))
    }

    pub async fn get_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<VirtualKeyRecord>, StoreError> {
        let sql_pg = "SELECT id, key_hash, key_prefix, tenant_id, user_id, key_alias, models_json, max_budget_usd, daily_budget_usd, rpm_limit, tpm_limit, spend_usd, daily_spend_usd, daily_reset_date, enabled, created_at, expires_at FROM virtual_keys WHERE key_hash = $1";
        let sql_sq = "SELECT id, key_hash, key_prefix, tenant_id, user_id, key_alias, models_json, max_budget_usd, daily_budget_usd, rpm_limit, tpm_limit, spend_usd, daily_spend_usd, daily_reset_date, enabled, created_at, expires_at FROM virtual_keys WHERE key_hash = ?1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let row = sqlx::query(sql_pg).bind(key_hash).fetch_optional(p).await?;
                Ok(row.map(row_to_key_pg))
            }
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql_sq).bind(key_hash).fetch_optional(p).await?;
                Ok(row.map(row_to_key_sq))
            }
        }
    }

    pub async fn list_keys_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<VirtualKeyRecord>, StoreError> {
        let sql_pg = "SELECT id, key_hash, key_prefix, tenant_id, user_id, key_alias, models_json, max_budget_usd, daily_budget_usd, rpm_limit, tpm_limit, spend_usd, daily_spend_usd, daily_reset_date, enabled, created_at, expires_at FROM virtual_keys WHERE tenant_id = $1 ORDER BY created_at DESC";
        let sql_sq = "SELECT id, key_hash, key_prefix, tenant_id, user_id, key_alias, models_json, max_budget_usd, daily_budget_usd, rpm_limit, tpm_limit, spend_usd, daily_spend_usd, daily_reset_date, enabled, created_at, expires_at FROM virtual_keys WHERE tenant_id = ?1 ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql_pg).bind(tenant_id).fetch_all(p).await?;
                Ok(rows.into_iter().map(row_to_key_pg).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql_sq).bind(tenant_id).fetch_all(p).await?;
                Ok(rows.into_iter().map(row_to_key_sq).collect())
            }
        }
    }

    pub async fn update_virtual_key(
        &self,
        input: UpdateVirtualKeyInput,
    ) -> Result<VirtualKeyRecord, StoreError> {
        let mut rec = self
            .get_key_by_hash(&input.key_hash)
            .await?
            .ok_or(StoreError::NotFound)?;
        if let Some(a) = input.key_alias {
            rec.key_alias = Some(a);
        }
        if let Some(m) = input.models {
            rec.models = m;
        }
        if let Some(b) = input.max_budget_usd {
            rec.max_budget_usd = Some(b);
        }
        if let Some(d) = input.daily_budget_usd {
            rec.daily_budget_usd = Some(d);
        }
        if let Some(r) = input.rpm_limit {
            rec.rpm_limit = Some(r);
        }
        if let Some(t) = input.tpm_limit {
            rec.tpm_limit = Some(t);
        }
        if let Some(e) = input.enabled {
            rec.enabled = e;
        }
        let models_json = serde_json::to_string(&rec.models).unwrap_or_else(|_| "[\"*\"]".to_string());
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE virtual_keys SET key_alias=$1, models_json=$2, max_budget_usd=$3, daily_budget_usd=$4, rpm_limit=$5, tpm_limit=$6, enabled=$7 WHERE key_hash=$8",
                )
                .bind(&rec.key_alias)
                .bind(&models_json)
                .bind(rec.max_budget_usd)
                .bind(rec.daily_budget_usd)
                .bind(rec.rpm_limit)
                .bind(rec.tpm_limit)
                .bind(rec.enabled)
                .bind(&rec.key_hash)
                .execute(p)
                .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE virtual_keys SET key_alias=?1, models_json=?2, max_budget_usd=?3, daily_budget_usd=?4, rpm_limit=?5, tpm_limit=?6, enabled=?7 WHERE key_hash=?8",
                )
                .bind(&rec.key_alias)
                .bind(&models_json)
                .bind(rec.max_budget_usd)
                .bind(rec.daily_budget_usd)
                .bind(rec.rpm_limit)
                .bind(rec.tpm_limit)
                .bind(rec.enabled)
                .bind(&rec.key_hash)
                .execute(p)
                .await?;
            }
        }
        Ok(rec)
    }

    pub async fn delete_virtual_key(&self, key_hash: &str) -> Result<bool, StoreError> {
        let affected = match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query("DELETE FROM virtual_keys WHERE key_hash = $1")
                    .bind(key_hash)
                    .execute(p)
                    .await?
                    .rows_affected()
            }
            DbPool::Sqlite(p) => {
                sqlx::query("DELETE FROM virtual_keys WHERE key_hash = ?1")
                    .bind(key_hash)
                    .execute(p)
                    .await?
                    .rows_affected()
            }
        };
        Ok(affected > 0)
    }

    pub async fn record_spend(
        &self,
        log: &SpendLogRecord,
        today_utc: &str,
    ) -> Result<(), StoreError> {
        let created_str = log.created_at.to_rfc3339();
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(
                    r#"INSERT INTO spend_logs
                    (id, request_id, key_hash, tenant_id, user_id, model, upstream_id,
                     prompt_tokens, completion_tokens, total_tokens, cost_usd, status_code, latency_ms, created_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)"#,
                )
                .bind(&log.id)
                .bind(&log.request_id)
                .bind(&log.key_hash)
                .bind(&log.tenant_id)
                .bind(&log.user_id)
                .bind(&log.model)
                .bind(&log.upstream_id)
                .bind(log.prompt_tokens)
                .bind(log.completion_tokens)
                .bind(log.total_tokens)
                .bind(log.cost_usd)
                .bind(log.status_code)
                .bind(log.latency_ms)
                .bind(&created_str)
                .execute(p)
                .await?;

                sqlx::query(
                    r#"UPDATE virtual_keys
                    SET spend_usd = spend_usd + $1,
                        daily_spend_usd = CASE WHEN daily_reset_date = $2 THEN daily_spend_usd + $1 ELSE $1 END,
                        daily_reset_date = $2
                    WHERE key_hash = $3"#,
                )
                .bind(log.cost_usd)
                .bind(today_utc)
                .bind(&log.key_hash)
                .execute(p)
                .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(
                    r#"INSERT INTO spend_logs
                    (id, request_id, key_hash, tenant_id, user_id, model, upstream_id,
                     prompt_tokens, completion_tokens, total_tokens, cost_usd, status_code, latency_ms, created_at)
                    VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#,
                )
                .bind(&log.id)
                .bind(&log.request_id)
                .bind(&log.key_hash)
                .bind(&log.tenant_id)
                .bind(&log.user_id)
                .bind(&log.model)
                .bind(&log.upstream_id)
                .bind(log.prompt_tokens)
                .bind(log.completion_tokens)
                .bind(log.total_tokens)
                .bind(log.cost_usd)
                .bind(log.status_code)
                .bind(log.latency_ms)
                .bind(&created_str)
                .execute(p)
                .await?;

                sqlx::query(
                    r#"UPDATE virtual_keys
                    SET spend_usd = spend_usd + ?1,
                        daily_spend_usd = CASE WHEN daily_reset_date = ?2 THEN daily_spend_usd + ?1 ELSE ?1 END,
                        daily_reset_date = ?2
                    WHERE key_hash = ?3"#,
                )
                .bind(log.cost_usd)
                .bind(today_utc)
                .bind(&log.key_hash)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn list_spend_logs(
        &self,
        tenant_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SpendLogRecord>, StoreError> {
        let clamped = limit.clamp(1, 500);
        match (&self.pool, tenant_id) {
            (DbPool::Postgres(p), Some(t)) => {
                let rows = sqlx::query(
                    "SELECT id, request_id, key_hash, tenant_id, user_id, model, upstream_id, prompt_tokens, completion_tokens, total_tokens, cost_usd, status_code, latency_ms, created_at FROM spend_logs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
                )
                .bind(t)
                .bind(clamped)
                .fetch_all(p)
                .await?;
                Ok(rows.into_iter().map(row_to_log_pg).collect())
            }
            (DbPool::Postgres(p), None) => {
                let rows = sqlx::query(
                    "SELECT id, request_id, key_hash, tenant_id, user_id, model, upstream_id, prompt_tokens, completion_tokens, total_tokens, cost_usd, status_code, latency_ms, created_at FROM spend_logs ORDER BY created_at DESC LIMIT $1",
                )
                .bind(clamped)
                .fetch_all(p)
                .await?;
                Ok(rows.into_iter().map(row_to_log_pg).collect())
            }
            (DbPool::Sqlite(p), Some(t)) => {
                let rows = sqlx::query(
                    "SELECT id, request_id, key_hash, tenant_id, user_id, model, upstream_id, prompt_tokens, completion_tokens, total_tokens, cost_usd, status_code, latency_ms, created_at FROM spend_logs WHERE tenant_id = ?1 ORDER BY created_at DESC LIMIT ?2",
                )
                .bind(t)
                .bind(clamped)
                .fetch_all(p)
                .await?;
                Ok(rows.into_iter().map(row_to_log_sq).collect())
            }
            (DbPool::Sqlite(p), None) => {
                let rows = sqlx::query(
                    "SELECT id, request_id, key_hash, tenant_id, user_id, model, upstream_id, prompt_tokens, completion_tokens, total_tokens, cost_usd, status_code, latency_ms, created_at FROM spend_logs ORDER BY created_at DESC LIMIT ?1",
                )
                .bind(clamped)
                .fetch_all(p)
                .await?;
                Ok(rows.into_iter().map(row_to_log_sq).collect())
            }
        }
    }
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn row_to_key_pg(row: sqlx::postgres::PgRow) -> VirtualKeyRecord {
    let models_json: String = row.get("models_json");
    let created_str: String = row.get("created_at");
    let expires_str: Option<String> = row.get("expires_at");
    VirtualKeyRecord {
        id: row.get("id"),
        key_hash: row.get("key_hash"),
        key_prefix: row.get("key_prefix"),
        tenant_id: row.get("tenant_id"),
        user_id: row.get("user_id"),
        key_alias: row.get("key_alias"),
        models: serde_json::from_str(&models_json).unwrap_or_else(|_| vec!["*".to_string()]),
        max_budget_usd: row.get("max_budget_usd"),
        daily_budget_usd: row.get("daily_budget_usd"),
        rpm_limit: row.get("rpm_limit"),
        tpm_limit: row.get("tpm_limit"),
        spend_usd: row.get("spend_usd"),
        daily_spend_usd: row.get("daily_spend_usd"),
        daily_reset_date: row.get("daily_reset_date"),
        enabled: row.get("enabled"),
        created_at: parse_dt(&created_str),
        expires_at: expires_str.as_deref().map(parse_dt),
    }
}

fn row_to_key_sq(row: sqlx::sqlite::SqliteRow) -> VirtualKeyRecord {
    let models_json: String = row.get("models_json");
    let created_str: String = row.get("created_at");
    let expires_str: Option<String> = row.get("expires_at");
    VirtualKeyRecord {
        id: row.get("id"),
        key_hash: row.get("key_hash"),
        key_prefix: row.get("key_prefix"),
        tenant_id: row.get("tenant_id"),
        user_id: row.get("user_id"),
        key_alias: row.get("key_alias"),
        models: serde_json::from_str(&models_json).unwrap_or_else(|_| vec!["*".to_string()]),
        max_budget_usd: row.get("max_budget_usd"),
        daily_budget_usd: row.get("daily_budget_usd"),
        rpm_limit: row.get("rpm_limit"),
        tpm_limit: row.get("tpm_limit"),
        spend_usd: row.get("spend_usd"),
        daily_spend_usd: row.get("daily_spend_usd"),
        daily_reset_date: row.get("daily_reset_date"),
        enabled: row.get("enabled"),
        created_at: parse_dt(&created_str),
        expires_at: expires_str.as_deref().map(parse_dt),
    }
}

fn row_to_log_pg(row: sqlx::postgres::PgRow) -> SpendLogRecord {
    let created_str: String = row.get("created_at");
    SpendLogRecord {
        id: row.get("id"),
        request_id: row.get("request_id"),
        key_hash: row.get("key_hash"),
        tenant_id: row.get("tenant_id"),
        user_id: row.get("user_id"),
        model: row.get("model"),
        upstream_id: row.get("upstream_id"),
        prompt_tokens: row.get("prompt_tokens"),
        completion_tokens: row.get("completion_tokens"),
        total_tokens: row.get("total_tokens"),
        cost_usd: row.get("cost_usd"),
        status_code: row.get("status_code"),
        latency_ms: row.get("latency_ms"),
        created_at: parse_dt(&created_str),
    }
}

fn row_to_log_sq(row: sqlx::sqlite::SqliteRow) -> SpendLogRecord {
    let created_str: String = row.get("created_at");
    SpendLogRecord {
        id: row.get("id"),
        request_id: row.get("request_id"),
        key_hash: row.get("key_hash"),
        tenant_id: row.get("tenant_id"),
        user_id: row.get("user_id"),
        model: row.get("model"),
        upstream_id: row.get("upstream_id"),
        prompt_tokens: row.get("prompt_tokens"),
        completion_tokens: row.get("completion_tokens"),
        total_tokens: row.get("total_tokens"),
        cost_usd: row.get("cost_usd"),
        status_code: row.get("status_code"),
        latency_ms: row.get("latency_ms"),
        created_at: parse_dt(&created_str),
    }
}
