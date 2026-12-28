use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamKind {
    Openai,
    Deepseek,
    Anthropic,
    NewApi,
    Sub2api,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ModelPricing {
    pub id: String,
    #[serde(default)]
    pub upstream_model: Option<String>,
    #[serde(default = "default_input_cost")]
    pub input_cost_per_1m: f64,
    #[serde(default = "default_output_cost")]
    pub output_cost_per_1m: f64,
}

fn default_input_cost() -> f64 {
    0.50
}

fn default_output_cost() -> f64 {
    1.50
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamConfig {
    pub id: String,
    pub kind: UpstreamKind,
    pub base_url: String,
    /// Direct API key or env var reference via `api_key_env`
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: u32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Dynamically discover live models via upstream `/models` (default: true).
    #[serde(default = "default_discover_models")]
    pub discover_models: bool,
    /// Default input cost per 1M tokens for dynamically discovered models not explicitly listed in `models`.
    #[serde(default = "default_input_cost")]
    pub default_input_cost_per_1m: f64,
    /// Default output cost per 1M tokens for dynamically discovered models not explicitly listed in `models`.
    #[serde(default = "default_output_cost")]
    pub default_output_cost_per_1m: f64,
    #[serde(default)]
    pub models: Vec<ModelPricing>,
}

fn default_priority() -> u32 {
    100
}

fn default_enabled() -> bool {
    true
}

fn default_discover_models() -> bool {
    true
}

impl UpstreamConfig {
    pub fn resolve_api_key(&self) -> Option<String> {
        if let Some(env_name) = &self.api_key_env
            && let Ok(v) = env::var(env_name) {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        self.api_key
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct UpstreamsFile {
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub listen_addr: String,
    pub database_url: String,
    pub master_key: String,
    pub upstreams: Vec<UpstreamConfig>,
    pub request_timeout_secs: u64,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, String> {
        let listen_addr =
            env::var("LITELLM_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:4000".to_string());
        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite::memory:".to_string());
        let master_key = env::var("LITELLM_MASTER_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "LITELLM_MASTER_KEY is required".to_string())?;
        let request_timeout_secs = env::var("LITELLM_REQUEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(180);

        let upstreams = if let Ok(path) = env::var("LITELLM_UPSTREAMS_CONFIG") {
            load_upstreams_file(Path::new(&path))?
        } else {
            Vec::new()
        };

        Ok(Self {
            listen_addr,
            database_url,
            master_key,
            upstreams,
            request_timeout_secs,
        })
    }
}

pub fn load_upstreams_file(path: &Path) -> Result<Vec<UpstreamConfig>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read upstreams config {}: {e}", path.display()))?;
    let parsed: UpstreamsFile = serde_yaml::from_str(&raw)
        .map_err(|e| format!("failed to parse upstreams YAML {}: {e}", path.display()))?;
    Ok(parsed.upstreams)
}
