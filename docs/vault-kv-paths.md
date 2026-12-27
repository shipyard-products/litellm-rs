# AI Gateway (`litellm-rs`) Vault KV v2 Path Contract

This document defines the Vault KV v2 path layout, field schemas, least-privilege policies, runtime environment mapping, and rotation procedures for `litellm-rs` and its upstream LLM providers (`google-aistudio`, `openai`, and `deepseek`). **Strict No Claude policy:** neither direct Anthropic nor AWS Bedrock Claude is permitted under `ai-gateway`.

> **Security rule:** Never commit secret values to Git, YAML, Terraform variables, CI logs, or artifacts. Always populate credentials via stdin JSON or the Vault UI.

## 1. KV v2 Path Tree

All secrets live under the environment-first `kv/` (KV v2) mount. Allowed `<env>` values are `dev`, `sit`, `uat`, and `prod`. Do **not** create `kv/shared/ai-gateway/*` or reuse credentials across environments.

```text
kv/<env>/services/ai-gateway/
├── runtime/
│   └── litellm-rs                    # Gateway master key & database URL (isolated from provider keys)
└── providers/
    ├── google-aistudio               # Google AI Studio API key (aistudio.google.com)
    ├── openai                        # OpenAI API key (project-scoped service account recommended)
    └── deepseek                      # DeepSeek official API key
```

In Vault HTTP API / HCL policies, KV v2 paths resolve to `kv/data/<env>/services/ai-gateway/...` and metadata to `kv/metadata/<env>/services/ai-gateway/...`.

### Separation Rationale

- **One provider per path:** Revoking or rotating a single provider key only impacts that path and its upstream pool.
- **Strict No Claude policy:** Neither direct Anthropic official API keys (`providers/anthropic`) nor AWS Bedrock Claude (`providers/aws-bedrock-claude`) are allowed under `ai-gateway`. Both paths are permanently absent and explicitly denied in Vault ACLs.
- **Legacy compatibility note:** Existing `kv/<env>/ai-aggregator/litellm/...` paths remain untouched for legacy UAT automation. All new `litellm-rs` / XWorkmate Remote Desktop workloads use `kv/<env>/services/ai-gateway/...`.

## 2. Field Schemas

### 2.1 `kv/<env>/services/ai-gateway/providers/google-aistudio`

| Key | Required | Default / Example | Description |
| --- | --- | --- | --- |
| `api_key` | Yes | `""` (initialized) | API key from https://aistudio.google.com |
| `base_url` | Yes | `https://generativelanguage.googleapis.com/v1beta/openai` | OpenAI-compatible endpoint |
| `gcp_project_id` | Recommended | `""` | Linked GCP project ID for billing & quota correlation |
| `allowed_models` | Recommended | `gemini-2.5-pro,gemini-2.5-flash` | Comma-separated model allowlist |
| `monthly_budget_usd` | Recommended | `100` | Upstream monthly soft budget ceiling |
| `owner` | Yes | `platform-ops` | Secret owner team |
| `rotation_interval_days` | Yes | `90` | Target rotation cadence |
| `rotated_at` | Recommended | `""` (ISO-8601) | Last rotation timestamp |
| `status` | Yes | `pending_key` → `active` | Lifecycle marker |

### 2.2 `kv/<env>/services/ai-gateway/providers/openai`

| Key | Required | Default / Example | Description |
| --- | --- | --- | --- |
| `api_key` | Yes | `""` (initialized) | Project-scoped Service Account key (`sk-proj-...`) |
| `base_url` | Yes | `https://api.openai.com/v1` | OpenAI API base URL |
| `organization_id` | Optional | `""` | `org-...` if scoped to a specific org |
| `project_id` | Recommended | `""` | `proj_...` tied to OpenAI console budget cap |
| `allowed_models` | Recommended | `gpt-5,gpt-4.1,o4-mini` | Comma-separated model allowlist |
| `monthly_budget_usd` | Recommended | `200` | Upstream monthly soft budget ceiling |
| `owner` | Yes | `platform-ops` | Secret owner team |
| `rotation_interval_days` | Yes | `90` | Target rotation cadence |
| `rotated_at` | Recommended | `""` (ISO-8601) | Last rotation timestamp |
| `status` | Yes | `pending_key` → `active` | Lifecycle marker |

### 2.3 `kv/<env>/services/ai-gateway/providers/deepseek`

| Key | Required | Default / Example | Description |
| --- | --- | --- | --- |
| `api_key` | Yes | `""` (initialized) | DeepSeek official API key |
| `base_url` | Yes | `https://api.deepseek.com` | DeepSeek API base URL |
| `allowed_models` | Recommended | `deepseek-chat,deepseek-reasoner` | Comma-separated model allowlist |
| `monthly_budget_usd` | Recommended | `100` | Upstream monthly soft budget ceiling |
| `owner` | Yes | `platform-ops` | Secret owner team |
| `rotation_interval_days` | Yes | `90` | Target rotation cadence |
| `rotated_at` | Recommended | `""` (ISO-8601) | Last rotation timestamp |
| `status` | Yes | `pending_key` → `active` | Lifecycle marker |

### 2.4 `kv/<env>/services/ai-gateway/runtime/litellm-rs`

| Key | Required | Default / Example | Description |
| --- | --- | --- | --- |
| `master_key` | Yes | `""` (initialized) | `LITELLM_MASTER_KEY` for admin virtual-key issuance only (never expose to DSH tenants) |
| `database_url` | Yes | `sqlite:///var/lib/litellm-rs/gateway.db?mode=rwc` | `DATABASE_URL` (SQLite single-node now; switch to remote PostgreSQL on extraction) |
| `owner` | Yes | `platform-ops` | Secret owner team |
| `rotation_interval_days` | Yes | `90` | Target rotation cadence |
| `rotated_at` | Recommended | `""` (ISO-8601) | Last rotation timestamp |
| `status` | Yes | `pending_key` → `active` | Lifecycle marker |

## 3. Three-Role Least-Privilege Policies

| Policy | Consumer | Scope |
| --- | --- | --- |
| `prod-litellm-rs-reader` | `litellm-rs` runtime node / workload identity | Exact `read` on 4 `kv/data/prod/services/ai-gateway/...` paths only (no `list`, no wildcards, explicit `deny` on `providers/anthropic` and `providers/aws-bedrock-claude`) |
| `prod-ai-gateway-secrets-admin` | Secret owner / protected rotation job | `create`, `update`, `read`, `list` under `kv/{data,metadata}/prod/services/ai-gateway/*` (no `destroy`/`delete`, explicit `deny` on `providers/anthropic` and `providers/aws-bedrock-claude`) |
| `prod-ai-gateway-secrets-auditor` | Security / compliance audit | `read`, `list` on `kv/metadata/prod/services/ai-gateway/*` only (no plaintext `kv/data/*`) |

```hcl
# prod-litellm-rs-reader
path "kv/data/prod/services/ai-gateway/runtime/litellm-rs" {
  capabilities = ["read"]
}
path "kv/data/prod/services/ai-gateway/providers/google-aistudio" {
  capabilities = ["read"]
}
path "kv/data/prod/services/ai-gateway/providers/openai" {
  capabilities = ["read"]
}
path "kv/data/prod/services/ai-gateway/providers/deepseek" {
  capabilities = ["read"]
}
path "kv/data/prod/services/ai-gateway/providers/anthropic" {
  capabilities = ["deny"]
}
path "kv/data/prod/services/ai-gateway/providers/aws-bedrock-claude" {
  capabilities = ["deny"]
}

# prod-ai-gateway-secrets-admin
path "kv/data/prod/services/ai-gateway/*" {
  capabilities = ["create", "update", "read", "list"]
}
path "kv/metadata/prod/services/ai-gateway/*" {
  capabilities = ["create", "update", "read", "list"]
}
path "kv/data/prod/services/ai-gateway/providers/anthropic" {
  capabilities = ["deny"]
}
path "kv/metadata/prod/services/ai-gateway/providers/anthropic" {
  capabilities = ["deny"]
}
path "kv/data/prod/services/ai-gateway/providers/aws-bedrock-claude" {
  capabilities = ["deny"]
}
path "kv/metadata/prod/services/ai-gateway/providers/aws-bedrock-claude" {
  capabilities = ["deny"]
}

# prod-ai-gateway-secrets-auditor
path "kv/metadata/prod/services/ai-gateway/*" {
  capabilities = ["read", "list"]
}
```

Metadata retention is configured with `max_versions=10` on every path.

## 4. Runtime Environment Mapping (`/etc/xworkmate/litellm-rs.env`)

Rendered by Ansible / External Secrets Operator to `0600 root:root`:

| Environment Variable | Vault Source |
| --- | --- |
| `LITELLM_MASTER_KEY` | `kv/prod/services/ai-gateway/runtime/litellm-rs#master_key` |
| `DATABASE_URL` | `kv/prod/services/ai-gateway/runtime/litellm-rs#database_url` |
| `UPSTREAM_GOOGLE_AISTUDIO_API_KEY` | `kv/prod/services/ai-gateway/providers/google-aistudio#api_key` |
| `UPSTREAM_OPENAI_API_KEY` | `kv/prod/services/ai-gateway/providers/openai#api_key` |
| `UPSTREAM_DEEPSEEK_API_KEY` | `kv/prod/services/ai-gateway/providers/deepseek#api_key` |

## 5. Safe Population, Rotation & Revocation Runbook

Never pass secret values directly on the command line (avoids shell history and process-list exposure). Use stdin JSON via a temporary `0600` file and delete it immediately after write:

```bash
# Example: populate/rotate OpenAI key safely (use Vault UI or 0600 temp JSON)
cat <<'JSON' | vault kv patch kv/prod/services/ai-gateway/providers/openai -
{
  "api_key": "<REPLACE_VIA_SECURE_INPUT>",
  "rotated_at": "2026-12-27T00:00:00Z",
  "status": "active"
}
JSON
```

- **Verify without leaking values:** `vault kv metadata get kv/prod/services/ai-gateway/providers/openai`
- **Emergency revocation:**
  1. Disable/revoke the compromised key in the upstream provider console (Google AI Studio / OpenAI / AWS IAM).
  2. Disable the upstream entry in `/etc/xworkmate/litellm-rs-upstreams.yaml` and restart `litellm-rs.service`.
  3. Write replacement key to Vault, update `rotated_at` and `status="active"`, re-render `/etc/xworkmate/litellm-rs.env`, restart `litellm-rs.service`, and verify `/health`.
