# AI Gateway (`litellm-rs`) Vault KV v2 Path Contract

This document defines the Vault KV v2 path layout, field schemas, least-privilege policies, runtime environment mapping, and rotation procedures for `litellm-rs` and its upstream LLM providers (`google-aistudio`, `openai`, `aws-bedrock-claude`, and `deepseek`).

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
    ├── aws-bedrock-claude            # AWS Enterprise Claude Code (Amazon Bedrock ONLY — direct Anthropic API keys rejected)
    └── deepseek                      # DeepSeek official API key
```

In Vault HTTP API / HCL policies, KV v2 paths resolve to `kv/data/<env>/services/ai-gateway/...` and metadata to `kv/metadata/<env>/services/ai-gateway/...`.

### Separation Rationale

- **One provider per path:** Revoking or rotating a single provider key only impacts that path and its upstream pool.
- **Enterprise Bedrock only for Claude:** Claude models and Claude Code are strictly restricted to AWS Enterprise Bedrock (`providers/aws-bedrock-claude`). Direct Anthropic official API keys (`providers/anthropic`) are unsupported, rejected by policy, and explicitly denied in Vault ACLs.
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

### 2.3 `kv/<env>/services/ai-gateway/providers/aws-bedrock-claude`

Supports three mutually distinct authentication modes controlled by `auth_mode`:

- `bedrock_api_key`: Uses `bedrock_bearer_token` (`AWS_BEARER_TOKEN_BEDROCK`).
- `iam_static`: Uses dedicated least-privilege IAM user keys (`bedrock:InvokeModel*` only).
- `sts_assume_role`: Preferred for production workloads using OIDC/workload identity to assume `aws_role_arn`.

| Key | Required | Default / Example | Description |
| --- | --- | --- | --- |
| `auth_mode` | Yes | `bedrock_api_key` | `bedrock_api_key` \| `iam_static` \| `sts_assume_role` |
| `aws_region` | Yes | `us-east-1` | Bedrock region with Claude inference profile enabled |
| `aws_account_id` | Recommended | `""` | 12-digit enterprise AWS account ID |
| `bedrock_bearer_token` | When `bedrock_api_key` | `""` | Maps to `AWS_BEARER_TOKEN_BEDROCK` |
| `aws_access_key_id` | When `iam_static` | `""` | Least-privilege IAM access key ID |
| `aws_secret_access_key` | When `iam_static` | `""` | Least-privilege IAM secret access key |
| `aws_role_arn` | When `sts_assume_role` | `""` | IAM Role ARN for STS assumption |
| `default_model_id` | Yes | `global.anthropic.claude-sonnet-4-5-20250929-v1:0` | Bedrock Inference Profile ID |
| `small_fast_model_id` | Optional | `""` | Fast auxiliary model Inference Profile ID |
| `claude_code_use_bedrock` | Yes | `1` | Maps to `CLAUDE_CODE_USE_BEDROCK=1` |
| `owner` | Yes | `platform-ops` | Secret owner team |
| `rotation_interval_days` | Yes | `60` | Target rotation cadence (30–60d for static keys) |
| `rotated_at` | Recommended | `""` (ISO-8601) | Last rotation timestamp |
| `status` | Yes | `pending_key` → `active` | Lifecycle marker |

### 2.4 `kv/<env>/services/ai-gateway/providers/deepseek`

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

### 2.5 `kv/<env>/services/ai-gateway/runtime/litellm-rs`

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
| `prod-litellm-rs-reader` | `litellm-rs` runtime node / workload identity | Exact `read` on 5 `kv/data/prod/services/ai-gateway/...` paths only (no `list`, no wildcards, explicit `deny` on `providers/anthropic`) |
| `prod-ai-gateway-secrets-admin` | Secret owner / protected rotation job | `create`, `update`, `read`, `list` under `kv/{data,metadata}/prod/services/ai-gateway/*` (no `destroy`/`delete`, explicit `deny` on `providers/anthropic`) |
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
path "kv/data/prod/services/ai-gateway/providers/aws-bedrock-claude" {
  capabilities = ["read"]
}
path "kv/data/prod/services/ai-gateway/providers/deepseek" {
  capabilities = ["read"]
}
path "kv/data/prod/services/ai-gateway/providers/anthropic" {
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
| `AWS_REGION` | `kv/prod/services/ai-gateway/providers/aws-bedrock-claude#aws_region` |
| `AWS_BEARER_TOKEN_BEDROCK` | `kv/prod/services/ai-gateway/providers/aws-bedrock-claude#bedrock_bearer_token` |
| `AWS_ACCESS_KEY_ID` | `kv/prod/services/ai-gateway/providers/aws-bedrock-claude#aws_access_key_id` |
| `AWS_SECRET_ACCESS_KEY` | `kv/prod/services/ai-gateway/providers/aws-bedrock-claude#aws_secret_access_key` |
| `CLAUDE_CODE_USE_BEDROCK` | `kv/prod/services/ai-gateway/providers/aws-bedrock-claude#claude_code_use_bedrock` |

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
