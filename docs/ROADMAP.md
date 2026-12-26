# PrivateMCP — Architecture & Roadmap

**PrivateMCP** is a self-hosted **MCP Gateway**.

It runs both:
- **Built-in MCP modules** (defined with `defineMcpModule` / `defineTool`, starting with `server-ops`), and
- **External upstream MCP servers** (proxying remote `Streamable HTTP`/`SSE` and pooled local `stdio` MCP servers),

behind **OAuth 2.1 + Local/OIDC login** (for web and remote MCP clients) and **scoped API keys** (for local IDEs, CLI tools, and scripts), with **custom endpoints (`/mcp/:slug`)** and **custom domains** to control which tools each client sees.

---

## Design Principles

1. **Scoped Endpoints Over Global Exposure**
   A single gateway can hold dozens of tools across many providers without dumping all of them into every client session. Custom endpoints (`/mcp/:slug`), provider filters, and per-tool allowlists keep each endpoint focused (recommended: 10–25 tools).
2. **Single Provider Interface**
   Built-in modules use `defineMcpModule` + `defineTool` (with automatic Zod schema introspection), and external upstream MCP servers implement the same `McpProvider` interface in `McpProviderRegistry`.
3. **Standard OAuth 2.1 + Direct API Keys**
   Unauthenticated requests to `/mcp*` always return RFC 9728 `401` + `WWW-Authenticate` for OAuth 2.1 discovery. `Authorization: Bearer pmcp_k_...` and `X-API-Key: pmcp_k_...` give local tools and scripts direct access under the same RBAC, scoping, and audit log checks.
4. **Self-Hosted Security Defaults**
   AES-256-GCM encrypted upstream and SSH credentials, SHA-256 hashed tokens and API keys, RBAC (`admin` / `operator` / `viewer`), SSRF and shell path/command rules, server secret stripping on child processes, and live audit logs over SSE.

---

## Architecture & Navigation

```text
   [Web & Remote MCP Clients (OAuth 2.1)]    [Local IDEs / CLI / Scripts (API Key)]
                        \                                  /
                         ▼                                ▼
               ┌────────────────────────────────────────────────────┐
               │  Layer 3: Access, Consent, RBAC & Audit Logs       │
               └─────────────────────────┬──────────────────────────┘
                                         ▼
               ┌────────────────────────────────────────────────────┐
               │  Layer 2: Custom Endpoints & Custom Domains        │
               │  • /mcp, /mcp/:slug, auto /mcp/<provider-slug>     │
               │  • Per-endpoint custom domains (separate OAuth     │
               │    issuer, Admin UI/API hidden behind 404)         │
               │  • Provider filtering & per-tool allow/denylists   │
               │  • Read-only enforcement & collision-safe prefixes │
               └───────────┬──────────────────────────┬─────────────┘
                           ▼                          ▼
               ┌──────────────────────────┐  ┌──────────────────────────┐
               │ Layer 1A: Built-in       │  │ Layer 1B: Upstream MCP   │
               │ • server-ops (19 tools)  │  │ • Remote HTTP / SSE      │
               │ • http-tools (Phase 5)   │  │ • Pooled local stdio     │
               └──────────────────────────┘  └──────────────────────────┘
```

### Sidebar Navigation
| Menu | Route | Purpose |
|---|---|---|
| **Dashboard** | `/dashboard` | System overview: endpoints, providers, active credentials, audit summary |
| **Providers** | `/providers` | Built-in modules (`server-ops` → `/providers/server-ops` Managed Hosts) and external upstream MCP servers |
| **Endpoints** | `/endpoints` | Defaults `/mcp`, `/mcp-readonly`, auto `/mcp/<provider>`, and custom `/mcp/:slug` endpoints |
| **Tools** | `/tools` | Searchable tool list across all providers with module and scope filters |
| **Access** | `/access` | Credentials view with **API Keys** (`?tab=api-keys`) and **OAuth** (`?tab=oauth`) tabs |
| **Audit Logs** | `/audit` | Live log of tool calls, auth events, and admin changes across built-in and upstream providers |

---

## Roadmap

### Phase 0 — Core Foundation (Completed)
- [x] OAuth 2.1 + OIDC server (RFC 9728, RFC 8414, RFC 7591 DCR, CIMD, RFC 7523 `private_key_jwt`, PKCE S256, refresh token rotation & reuse detection, RFC 8707 resource binding).
- [x] Built-in `server-ops` module: 19 tools + 3 prompts, Local & SSH drivers, path/command rules, automatic pre-edit/delete backups & rollback, async background jobs, `systemd`, Docker & Compose.
- [x] Monorepo setup, Dockerfile, session cookies, storage keys, and base configuration.
- [x] Load `.env` via `process.loadEnvFile()` in `apps/api/src/common/config/index.ts` to avoid macOS `tsx --watch` restart loops.

---

### Phase 1 — Scoped API Keys (Completed)
- [x] Shared contracts (`McpAuthType`, `McpProviderKind`, `ApiKeyRecord`, `CreateApiKeyInput/Response`) in `packages/contracts`.
- [x] SQLite `api_keys` table + Drizzle migration `0004_add_api_keys.sql`.
- [x] `apps/api/src/features/api-keys/` (SHA-256 hashed `pmcp_k_` keys, scopes, `allowedServerIds`, `allowedModules`, `readonlyOnly`, expiry, RBAC, revoke, delete, SSE broadcasts).
- [x] MCP auth middleware supporting both OAuth tokens and API keys (`Authorization: Bearer` + `X-API-Key`) while preserving RFC 9728 `401` discovery, blocking MCP keys from Dashboard API, and returning `403` when `readonlyOnly` keys hit `/mcp`.
- [x] **Access** view (`/access` with `API Keys` and `OAuth` tabs, one-time secret reveal, copyable client JSON config, redirects from `/api-keys` and `/oauth-clients`).
- [x] End-to-end tests, browser checks, and live HTTP JSON-RPC checks.

---

### Phase 2 — Modular Core & Navigation Refactor (Completed)
- [x] Shared MCP core in `apps/api/src/features/mcp/core/` (`types.ts`, `define-module.ts`, `registry.ts`) with `defineTool` / `defineMcpModule`, automatic Zod schema → `McpToolParameter[]` introspection, shared scope/audit wrapping, and empty `tools/list` fallback.
- [x] Split `mcp.service.ts` (~2,000 lines) into `modules/server-ops/` + `mcp.service.ts` (~68 lines).
- [x] Moved **Servers** under **Providers** (`/providers` → `/providers/server-ops`, with `/servers` redirect and `?module=` filter in **Tools**).

---

### Phase 3 — Upstream MCP Servers (`Streamable HTTP` / `SSE` & Pooled `stdio`) (Completed)

Proxy external MCP servers behind PrivateMCP OAuth, API keys, and audit logging.

#### 3A. Contracts & Database Schema
- [x] Add `packages/contracts/src/providers.ts` & enums (`UpstreamTransport`: `streamable_http` | `sse` | `stdio`; `UpstreamAuthType`: `none` | `bearer` | `api_key_header` | `custom_headers`; `ProviderStatus`: `online` | `offline` | `error` | `unknown`).
- [x] Add `mcp_providers` table in `apps/api/src/features/providers/schema/providers.schema.ts` + migration `0005_add_mcp_providers.sql`:
  - Identity: `id`, `slug` (unique, used for tool prefixing), `name`, `description`, `kind`, `enabled`.
  - Remote HTTP/SSE config: `url`, `transport`, `authType`, `encryptedAuthJson`, `allowPrivateNetwork`, `timeoutMs`.
  - Local `stdio` config: `command`, `argsJson`, `cwd`, `encryptedEnvJson`, `idleTimeoutMs`.
  - Tool policies: `toolPrefix`, `prefixMode` (`auto` | `always` | `never`), `cachedToolsJson`, `toolPoliciesJson` (per-tool `enabled`, `requiredScope` override, `readonlyAllowed` override).
  - Status metadata: `status`, `lastError`, `lastSyncedAt`, `createdAt`, `updatedAt`.
- [x] Add `SseEventType.PROVIDER_UPDATED`.

#### 3B. Upstream Remote MCP Driver (`Streamable HTTP` & `SSE`)
- [x] Implement `UpstreamHttpDriver` using `@modelcontextprotocol/sdk/client` (`Client`, `StreamableHTTPClientTransport`, `SSEClientTransport`).
- [x] Decrypt upstream auth credentials on demand and inject headers (`Authorization: Bearer ...`, custom API key header, or custom headers).
- [x] SSRF protection: block private/loopback/link-local IPs by default unless `allowPrivateNetwork: true` is set by an `ADMIN` (for Docker/LAN services).
- [x] Implement `discoverTools()` (sync tool definitions & `ToolAnnotations` such as `readOnlyHint` / `destructiveHint` into `cachedToolsJson`) and `callTool(name, args)`.

#### 3C. Pooled Local `stdio` Process Manager
- [x] Gate behind `CONFIG.ENABLE_STDIO_PROVIDERS` (default `!IS_PROD`, opt-in in production) and `ADMIN`-only RBAC on create/update/delete.
- [x] Implement `StdioProviderPool` using `StdioClientTransport`:
  - Lazy-spawn on first sync or tool call and reuse running processes across requests.
  - Configurable idle timeout (default 5 min) to stop inactive child processes.
  - Strip server secrets (`JWT_SECRET`, `ENCRYPTION_KEY`, `OIDC_CLIENT_SECRET`, `DATABASE_URL`, `METRICS_API_KEY`) before spawning; merge decrypted per-provider env vars.
  - Capture rolling `stderr` buffer for troubleshooting in UI and terminate child processes on `SIGINT`/`SIGTERM`.

#### 3D. `UpstreamMcpProvider` Adapter & Per-Tool Policies
- [x] Implement `UpstreamMcpProvider` conforming to `McpProvider` so upstream servers mount into `McpProviderRegistry` alongside `server-ops`.
- [x] Collision-safe tool naming (`<slug>__<toolName>` automatically on collision or when `prefixMode === "always"`).
- [x] Per-tool policy checks: skip disabled tools, enforce configured `requiredScope` (`mcp:read` / `mcp:write` / `mcp:exec`) and `readonlyAllowed` (default inferred from `annotations.readOnlyHint`, overridable per tool).
- [x] Route all proxied tool calls through `AuditService` with error normalization and secret redaction.

#### 3E. Providers API & UI (`/providers`, `/providers/:id`)
- [x] REST API (`GET/POST/PATCH/DELETE /api/v1/providers`, `POST /api/v1/providers/:id/sync`, `PATCH /api/v1/providers/:id/tools`).
- [x] `ProvidersView.tsx` to create/edit/test/sync HTTP/SSE and `stdio` providers (write-only encrypted secrets, status badges, error output).
- [x] Provider Detail view (`/providers/:id`) for managing discovered tools (enable/disable toggles, read-only & scope overrides, prefix preview, `stderr` output for `stdio`).
- [x] Automated tests using a local mock Streamable HTTP MCP server & mock `stdio` script + live browser verification.

---

### Phase 4 — Custom Endpoints (`/mcp/:slug`) & Custom Domains (Completed)

Expose only selected tools per client by path (`/mcp/:slug`) or custom hostname.

#### 4A. Endpoints Schema & Dynamic Routing
- [x] Add `mcp_endpoints` table (`id`, `slug`, `name`, `description`, `enabled`, `readonlyOnly`, `providerIdsJson`, `toolFilterMode` = `all` | `allowlist` | `denylist`, `toolListJson`, `createdAt`, `updatedAt`) + migration `0006_add_mcp_endpoints.sql`.
- [x] Keep `/mcp` and `/mcp-readonly` as default endpoints, plus **Automatic Provider Endpoints** at `/mcp/<provider-slug>` for every active provider.
- [x] Mount dynamic Express routes:
  - `POST/GET/DELETE /mcp/:slug`
  - `GET /.well-known/oauth-protected-resource/mcp/:slug` (RFC 9728)
  - `GET /.well-known/oauth-authorization-server/mcp/:slug` (RFC 8414)
- [x] Update `vite.config.ts` proxy and `apps/api/src/app.ts` SPA fallback so `/mcp/:slug` routes without colliding with frontend paths.

#### 4B. Endpoint-Aware OAuth 2.1, Consent, API Keys & Audit
- [x] Update RFC 8707 `validateAllowedResource` in `oauth.service.ts` to validate active `/mcp/:slug` endpoints and block cross-endpoint token reuse.
- [x] Make **OAuth Consent** (`ConsentView.tsx`) dynamic:
  - Show target endpoint name, slug, Resource URL, and active providers.
  - Show the **Authorized Servers** checklist only when the endpoint includes `server-ops`.
- [x] Allow **API Keys** to bind to a specific endpoint (or `/mcp` / `/mcp-readonly`) and generate JSON config pointing to `/mcp/:slug` (or its custom domain).
- [x] Add `endpointSlug` and `providerId` columns to `audit_logs` and filter controls to `AuditLogsView.tsx`.

#### 4C. Endpoints UI (`/endpoints`)
- [x] Add **Endpoints** to the sidebar (`Dashboard`, `Providers`, `Endpoints`, `Tools`, `Access`, `Audit Logs`).
- [x] Create `EndpointsView.tsx`: CRUD for custom endpoints, provider checkboxes, per-tool allowlist/denylist picker, tool-count warning above 20/30 tools, and URL / client JSON copy buttons.
- [x] Automated tests for `/mcp/:slug` OAuth + API key binding, cross-endpoint denial, and dynamic consent.

#### 4D. Custom Domains per Endpoint
- [x] Drizzle migration `0009_add_endpoint_custom_domains.sql` adding `mcp_endpoints.custom_domains_json`, `oauth_consent_requests.issuer_origin`, and `oauth_auth_codes.issuer_origin`.
- [x] `custom-domain.middleware.ts` matching incoming hostnames strictly against the DB allowlist (anti-Host-Header-Injection), returning `404` for Admin Dashboard & `/api/v1/*` on custom domains, and serving `/mcp`, root `/`, `/.well-known/*`, and `/oauth/*`.
- [x] Host-aware OAuth 2.1 (`RFC 9728`, `RFC 8414`, `RFC 8707`, `RFC 9207`, `RFC 7523`) so each custom domain acts as a separate connector origin while redirecting interactive consent to `PUBLIC_URL/oauth/consent?id=...` and blocking cross-host auth-code/refresh/access token reuse.
- [x] UI support in `EndpointsView.tsx` (Custom Domains editor + per-domain Copy/JSON buttons), `ConsentView.tsx`, and `ApiKeysView.tsx` + E2E tests in `apps/api/tests/endpoints.test.ts`.

---

### Phase 4.5 — Security Hardening, Audit Logging, Theme System & Production Ops (Completed)

- [x] **Audit Logging & Rate Limiting** (`0007_enrich_audit_logs.sql`): records **Tool Calls**, **Auth & Access**, and **Admin Changes** with client IP (`CF-Connecting-IP`/`X-Real-IP`/`X-Forwarded-For`), User-Agent, `X-Request-Id`, secret redaction, time-range/endpoint/provider filters, **JSON/CSV export**, retention (`AUDIT_RETENTION_DAYS`), and per-credential & per-endpoint MCP rate limiting (`MCP_RATE_LIMIT_PER_MIN`).
- [x] **Local Username/Password + Optional OIDC** (`0008_add_local_password_auth.sql`): built-in `scrypt` login with first-boot admin setup; optional OIDC SSO enables automatically when `OIDC_ISSUER_URL` + `OIDC_CLIENT_ID` are set.
- [x] **Session Token Invalidation & Hardening** (`0010_add_user_token_version.sql`): `users.token_version` invalidation on password change/logout, HS256 JWT pinning, verified-email requirement for OIDC account linking, SSRF redirect blocking, bounded rate-limit buckets, and aggregate metrics endpoint `GET /api/v1/metrics/summary`.
- [x] **Refreshable OAuth Token Revocation**: surfaces `refreshExpiresAt` on `OAuthTokenRecord` so sessions with expired access tokens but active refresh tokens remain marked `Refreshable` and revocable in `ClientsView.tsx`.
- [x] **Theme & UI Customization**: Dark default, Light, and System themes, 9 accent presets + custom color picker, Comfortable/Compact spacing (`AppearanceContext`, `AppearanceModal`, `ToastContext`, `AppLayout`, `Sidebar`, `ConfirmDialog`, `Pagination`, `SearchInput`, `Section`, `Skeleton`) + favicons and web manifest.
- [x] **CI/CD & Production Setup**: `.github/workflows/ci-app.yml` (token check, `pnpm lint`, `pnpm build`, API tests), `.github/workflows/publish-app.yml` (multi-arch GHCR Docker publish + GitHub Releases), ESLint configs across workspaces, `GET /api/v1/health/ready`, and SQLite WAL auto/periodic/graceful-shutdown (`wal_checkpoint(TRUNCATE)`) handling.

---

### Phase 5 — Declarative Tool Modules (Planned)

- [ ] **Built-in Module `http-tools` (Declarative REST / OpenAPI Tools)**:
  - Admin-defined HTTP/REST/Webhook tools stored in SQLite (or imported via JSON/YAML) registered as a standard `McpProvider` with hot-reload.
  - Selective OpenAPI/Swagger importer (pick specific operations instead of importing an entire spec).
  - Encrypted `{{secrets.KEY}}` substitution, URL encoding, SSRF checks, and JSON response field filtering.
- [ ] **Built-in Module `sql-templates`** *(optional)*:
  - Parameterized read-only SQL query templates for Postgres/MySQL/SQLite without exposing arbitrary raw SQL execution.
- [ ] **Upstream Prompts & Resources Proxy**:
  - Forward `prompts/*` and `resources/*` from upstream MCP servers in addition to `tools/*`.
- [ ] **Background Upstream Health Checks**:
  - Periodic upstream status polling and reconnect updates over SSE.

---

## Verification Checklist

Before merging or pushing changes:
1. Lint, shared contracts, builds & tests:
   ```bash
   pnpm lint && pnpm --filter @repo/contracts build && pnpm --filter web build && pnpm --filter api build && pnpm --filter api test
   ```
2. Design-token check (zero raw hex colors or default Tailwind palette classes in `apps/web/src/**/*.tsx`).
3. Named Drizzle migrations (`pnpm --filter api db:generate --name <name>`) and `db.transaction(...)` for multi-step writes.
4. Live browser verification (including hard-reloads on SPA routes and zero console/network errors) plus HTTP MCP JSON-RPC checks for protocol changes.
