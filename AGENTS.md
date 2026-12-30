# AGENTS.md — PrivateMCP Engineering Guide

Reference for contributors and coding agents working on **PrivateMCP** (a self-hosted **MCP Gateway**).

See [docs/ROADMAP.md](docs/ROADMAP.md) for architecture notes and phase status (**Phases 0–4 completed**; **Phase 5** planned).

## 1. Tech Stack & Workspace Map

- **Monorepo & CI/CD**: `pnpm` workspaces + Turborepo (`packages/contracts`, `packages/eslint-config`, `packages/typescript-config`), ESLint configs per workspace, and GitHub Actions in `.github/workflows/` (`ci-app.yml` for token check/lint/build/tests; `publish-app.yml` + `.github/scripts/` for multi-arch GHCR Docker publish & GitHub Releases).
- **Backend (`apps/api`, default port `3400`)**: Node.js 24 (ESM), Express 5, Drizzle ORM + `better-sqlite3` (SQLite WAL with `wal_autocheckpoint = 200`, `0600` POSIX file permissions on `.db`/`-wal`/`-shm`, periodic passive checkpoints, and graceful `TRUNCATE` flush on `SIGINT`/`SIGTERM`), Zod, `@modelcontextprotocol/sdk` (Streamable HTTP server + HTTP/SSE/`stdio` client), `openid-client` (OIDC upstream), `ssh2` (remote SSH server driver), SSE (`sse-manager.ts` with RBAC-scoped `sendToUserAndAdmins` / `sendToUsersAndAdmins` delivery for `JOB_UPDATED`, `API_KEY_UPDATED`, and `TOKEN_REVOKED`), Pino logger, OpenAPI 3.1 (`/api/docs`, `/api/openapi.json`), readiness probe `GET /api/v1/health/ready` (`{ status, version, timestamp }`), and aggregate metrics `GET /api/v1/metrics/summary` (protected by `METRICS_API_KEY` or dashboard session).
  - `src/common/`: `config`, `crypto`, `db`, `errors`, `logger`, `middleware` (`auth.middleware.ts`, `custom-domain.middleware.ts`, `rate-limit.middleware.ts`, `security.middleware.ts`, `request-context.ts`), `openapi`, `sse`.
  - `src/features/`: `auth`, `oauth`, `api-keys`, `providers`, `endpoints`, `servers`, `tools`, `audit`, `mcp`, `events`, `health`, `dashboard`, `jobs`.
  - `src/features/mcp/`: shared `core/` (`types.ts`, `define-module.ts`, `registry.ts`) + built-in `modules/server-ops/` (including raw-byte AES-256-GCM encrypted `file_revisions` using `pmcp:enc:v1:b64:...` with fail-closed `skip_backup` opt-out) + `service/mcp.service.ts` entry layer.
  - `src/features/providers/`: upstream MCP drivers (`UpstreamHttpDriver` + `upstreamHttpPool` with `POST /api/v1/providers/:id/pool/evict`, `StdioProviderPool`, `json-schema-zod.ts`, DNS-pinned `ssrf.ts`), `UpstreamMcpProvider` mounting into `McpProviderRegistry`, tool drift detection & opt-in approval (`0011_add_provider_auto_enable_new_tools.sql`, `POST /api/v1/providers/:id/tools/approve`), and upstream OAuth 2.1 client auth (`UpstreamOAuthService`, `0012_add_upstream_oauth.sql`, `/api/v1/providers/:id/oauth/*`).
  - `src/features/tools/` & `src/features/dashboard/`: interactive Tool Playground (`POST /api/v1/tools/test` via `InMemoryTransport`), plus dashboard endpoints (`GET /api/v1/dashboard/summary` with actionable `attention` items, `GET /api/v1/dashboard/analytics`, and `GET /api/v1/dashboard/runtime`).
  - Every domain feature follows the subfolder structure: `dto/*.dto.ts`, `schema/*.schema.ts`, `service/*.service.ts`, `controller/*.controller.ts`, `router/*.router.ts`.
- **Frontend (`apps/web`, dev port `5175`)**: React 19, Vite, React Router v7 (`React.lazy` route splitting), Tailwind CSS v4 semantic tokens (`src/common/styles/tokens.css`), theming (`AppearanceContext` via `data-theme` dark/light/system + 9 accent presets/custom color + `data-density`, `AppearanceModal.tsx`, `ToastContext`, `AppLayout.tsx`, `Sidebar.tsx`, shared `ui/` primitives), `useSSE`, `usePageTitle`, `api-client.ts`, `Logo.tsx`.
  - `src/features/`: `dashboard`, `providers`, `endpoints`, `servers`, `tools`, `access`, `api-keys`, `oauth`, `audit`, `auth`.
  - **Navigation**: `Dashboard` (`/dashboard`), `Providers` (`/providers`, with `server-ops` hosts at `/providers/server-ops` and upstream detail at `/providers/:id`), `Endpoints` (`/endpoints`), `Tools` (`/tools`), `Access` (`/access` with `API Keys` & `OAuth` tabs), `Audit Logs` (`/audit`). Keep legacy redirects (`/servers`, `/api-keys`, `/oauth-clients`) working.
- **Shared Contracts (`packages/contracts`)**: TypeScript enums, tuples, and DTOs (`enums.ts`, `appearance.ts`, `auth.ts`, `api-keys.ts`, `servers.ts`, `oauth.ts`, `providers.ts`, `endpoints.ts`, `mcp.ts`, `jobs.ts`, `audit.ts`, `dashboard.ts`).

## 2. MCP Gateway & Authentication Flow

1. **Scoped Tool Exposure**: Keep each client's tool list small (recommended: 10–25 tools) using custom endpoints (`/mcp/:slug`, automatic `/mcp/<provider-slug>`), custom domains per endpoint, provider filtering, and per-tool allowlists/policies instead of exposing every tool globally.
2. **Provider Interface**:
   - Define built-in modules with `defineMcpModule` + `defineTool` in `apps/api/src/features/mcp/core/` (automatic Zod schema introspection into `McpToolParameter[]` plus shared scope and audit wrapping).
   - Wrap external upstream MCP servers (`Streamable HTTP`, `SSE` with `upstreamHttpPool`, pooled `stdio`) as `McpProvider` instances in `McpProviderRegistry` with collision-safe `<slug>__<toolName>` prefixing, JSON Schema fidelity, `structuredContent` forwarding, upstream OAuth 2.1 (`oauth2_auth_code` & `oauth2_client_credentials`), tool drift detection & opt-in approval (`autoEnableNewTools`), and per-tool scope/read-only overrides.
3. **OAuth 2.1, API Keys & Custom Domains on `/mcp*` Endpoints**:
   - Unauthenticated requests to `/mcp`, `/mcp-readonly`, `/mcp/:slug`, or custom-domain `/mcp` MUST return `401 Unauthorized` with an RFC 9728 `WWW-Authenticate` header so OAuth 2.1 discovery works.
   - **Custom Domains per Endpoint (`mcp_endpoints.custom_domains_json`)**: `custom-domain.middleware.ts` checks incoming hostnames strictly against the DB allowlist (anti-Host-Header-Injection). Matched custom domains serve `/mcp`, root `/`, `/.well-known/*`, and `/oauth/*` with host-aware RFC 9728/8414/8707/9207/7523 OAuth 2.1 metadata/issuer/resource/audience, redirect interactive consent to primary `PUBLIC_URL/oauth/consent?id=...` (single login & single OIDC callback URI), reject cross-host auth codes/refresh/access tokens (`issuerOrigin` + RFC 8707 `resource`), and block the Admin Dashboard & `/api/v1/*` with `404`.
   - **OAuth 2.1 + Local/OIDC Login** (web & remote MCP clients): `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` (RFC 8414), `/.well-known/openid-configuration`; DCR (`POST /oauth/register`, RFC 7591) and CIMD (`https://` `client_id` with SSRF guard, `none` & RFC 7523 `private_key_jwt` via `jwks_uri`/inline `jwks` for `RS*`, `PS*`, `ES*`, `EdDSA`); PKCE `S256`; Dashboard/Consent login uses built-in `scrypt` username/password (with first-run admin setup) + optional OIDC SSO (`OIDC_ISSUER_URL` + `OIDC_CLIENT_ID`) → `/oauth/consent?id=...`; strict RFC 8707 `resource` binding, refresh token rotation with reuse detection, and `refreshExpiresAt` surfaced on `OAuthTokenRecord` so refreshable sessions remain revocable in the UI after the access token expires.
   - **Scoped API Keys** (local IDEs, CLI tools, scripts): SHA-256 hashed `pmcp_k_...` keys accepted via `Authorization: Bearer` or `X-API-Key`. Must run through the same RBAC, scoping, and `AuditService` checks, stay blocked from Dashboard `/api/v1/*` routes, and return `403` when a `readonlyOnly` key calls a write endpoint.

## 3. Core Rules

- **Strict Design Tokens**: Never use raw hex colors or default Tailwind palettes (`text-slate-*`, `bg-zinc-*`, `bg-black`, `text-white`) in `apps/web/src/**/*.tsx`; always use semantic tokens from `tokens.css`.
- **Strict Enums**: Define all finite states as `enum` + `as const` tuple arrays in `@repo/contracts`.
- **Transactions & Migrations**: Wrap multi-step writes in `db.transaction(...)`. Generate Drizzle migrations with explicit names: `pnpm --filter api db:generate --name <migration_name>`.
- **Register Page Titles**: Add every new frontend route to `apps/web/src/common/hooks/usePageTitle.ts`.
- **Plain, Self-Contained Copy**: Keep code comments, UI text, and docs (`README.md`, `AGENTS.md`, `docs/ROADMAP.md`) plain, direct, vendor-neutral, and self-contained. Avoid marketing buzzwords, vague jargon, external project references, personal domains, or specific AI vendor names.
- **Security & Ops Invariants**:
  - Do **not** add `use_sudo` to file tools (`read_file`, `write_file`, `edit_file`, `delete_file`, `move_file`); controlled `sudo -n` is limited to `systemd_manage`.
  - Upstream HTTP/SSE drivers and upstream OAuth 2.1 discovery/token fetches must use DNS-pinned `ssrfSafeFetch` and block private/loopback/link-local IPs by default unless an `ADMIN` explicitly sets `allowPrivateNetwork: true`.
  - Local server driver (`ServerDriver.LOCAL`) must remain disabled by default (`CONFIG.ENABLE_LOCAL_SERVER` defaults to `false`), enforced in `ServersService.create()` and `ServersService.getExecutor()`, strip server secrets (`JWT_SECRET`, `ENCRYPTION_KEY`, `OIDC_CLIENT_SECRET`, `DATABASE_URL`, `METRICS_API_KEY`, `ADMIN_PASSWORD`), and support optional `LOCAL_EXEC_UID`/`LOCAL_EXEC_GID` for local shell subprocesses.
  - Local `stdio` providers must require `CONFIG.ENABLE_STDIO_PROVIDERS` and `ADMIN`-only RBAC, strip PrivateMCP server secrets (`JWT_SECRET`, `ENCRYPTION_KEY`, `OIDC_CLIENT_SECRET`, `DATABASE_URL`, `METRICS_API_KEY`, `ADMIN_PASSWORD`) from child env, stop idle processes, and clean up on `SIGINT`/`SIGTERM`.
  - Custom domains must be validated strictly against `mcp_endpoints.custom_domains_json` (never trust arbitrary `Host`/`X-Forwarded-Host`), keep Admin Dashboard & `/api/v1/*` returning `404` on custom domains, and gate root `mcpPublicCors` on `req.customDomain` so wildcard CORS never leaks onto `/api/v1/*`.
  - Graceful `SIGINT`/`SIGTERM` shutdown must cancel running `exec_async` jobs (`JobsService.cancelAllRunning()`), close the HTTP server, tear down both `stdioProviderPool` and `upstreamHttpPool`, close the SSRF dispatcher (`closeSsrfDispatcher()`), run `wal_checkpoint(TRUNCATE)`, and close `better-sqlite3`. Kubernetes deployments using SQLite WAL should run `replicas: 1` with `Recreate` rollout strategy.
  - Load `.env` via `process.loadEnvFile()` in `apps/api/src/common/config/index.ts` (avoid `--env-file-if-exists=.env` with `tsx --watch` to prevent macOS restart loops).
  - Never add `better-sqlite3` to `onlyBuiltDependencies` in `pnpm-workspace.yaml` (it ships prebuilt binaries for Node 24).
  - In Docker deployments, set `DATABASE_URL=/app/data/app.db` (absolute path inside the mounted volume) so SQLite data persists across image rebuilds.

## 4. Verification Before Completing Tasks

1. Lint, build & test suite:
   ```bash
   pnpm lint && pnpm --filter @repo/contracts build && pnpm --filter web build && pnpm --filter api build && pnpm --filter api test
   ```
2. Verify zero raw hex colors or default Tailwind palette classes in `apps/web/src/**/*.tsx`.
3. For major UI or protocol milestones, run live browser E2E checks (including hard-reloads on SPA routes and zero console/network errors) plus live HTTP MCP JSON-RPC smoke tests.
