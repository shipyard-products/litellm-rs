# litellm-rs

Headless, zero-UI Rust AI gateway implementing LiteLLM + OpenAI + Anthropic + New-API/Sub2API compatibility for multi-tenant XWorkmate deployments.

## Features
- **Zero UI, low footprint**: Single Rust binary (`< 30 MiB` RSS idle), designed for co-location on `xworkmate-remote-desktop` and seamless future extraction to standalone hosts or Kubernetes.
- **Centralized Upstream Pooling**: Aggregates DeepSeek, OpenAI, Anthropic, New-API, and Sub2API upstreams with priority failover. Upstream API keys stay strictly server-side (via env/Vault).
- **Multi-Tenant Virtual Keys & Hard Quotas**: SHA-256 hashed virtual keys (`sk-xw-...`), per-tenant model allowlists, total & daily USD budgets, sliding-window RPM/TPM limits (`429 insufficient_quota` / `rate_limit_exceeded`), and strict cross-tenant isolation.
- **Database Backends**: Remote PostgreSQL (`DATABASE_URL=postgres://...`) for stateless production hosts, or SQLite for local testing.

## Endpoints
- `GET /health`, `GET /health/liveliness`
- `GET /v1/models`, `POST /v1/chat/completions`, `POST /v1/messages`
- `POST /key/generate`, `GET /key/info`, `POST /key/update`, `POST /key/delete`
- `GET /user/info`, `GET /spend/logs`
- `GET /api/status`, `GET /api/user/self` (New-API / Sub2API compatibility)

## Secrets & Vault Governance
- See [docs/vault-kv-paths.md](docs/vault-kv-paths.md) for the Vault KV v2 path contract (`kv/<env>/services/ai-gateway/...`), provider schemas (`google-aistudio`, `openai`, `deepseek`; strict **No Claude** policy denying both `providers/anthropic` and `providers/aws-bedrock-claude`), least-privilege policies, and rotation runbook.
