# PrivateMCP

Self-hosted MCP (Model Context Protocol) gateway with OAuth 2.1, optional OIDC SSO, and scoped API keys.

Run built-in MCP modules (`server-ops`) and proxy external MCP servers (`Streamable HTTP`, `SSE`, or local `stdio` CLIs) behind one server. Group tools into per-client endpoints (`/mcp/:slug`) or bind custom domains, with per-tool permissions and audit logging.

![PrivateMCP Dashboard](./docs/screenshot/dashboard.png)

---

## Features

- **MCP Providers (Built-in & Upstream)**
  - **Built-in `server-ops` Module (19 tools + 3 prompts)**: Manage SSH Linux hosts (and optional local host when `ENABLE_LOCAL_SERVER=true`) with range/tail file reading, search-and-replace editing, file search/glob, automatic raw-byte pre-edit backup and rollback, cross-server SFTP transfer, sync/async shell jobs, `systemd`, Docker & Docker Compose, and per-server path/command guardrails.
  - **Remote Upstream MCP Servers**: Proxy external `Streamable HTTP` and `SSE` MCP servers with AES-256-GCM encrypted credentials (`Bearer`, `API Key Header`, `Custom Headers`, and OAuth 2.1 client authentication via `oauth2_auth_code` & `oauth2_client_credentials` with RFC 9728/8414 metadata discovery, optional DCR, PKCE `S256`, and automatic token refresh), HTTP/SSE connection & session pooling (`UPSTREAM_HTTP_IDLE_TIMEOUT_MS`), and DNS-pinned SSRF protection (private/LAN networks require explicit admin opt-in).
  - **Local `stdio` MCP Servers**: Expose CLI-based MCP servers (`npx`, `node`, `uvx`) over HTTP/OAuth with lazy process pooling, idle cleanup, server secret stripping, and `stderr` logs.
  - **MCP Fidelity & Per-Tool Policies**: Automatic `<slug>__<tool>` prefixing on name collisions, JSON Schema fidelity, built-in tool annotations, `structuredContent` forwarding, per-tool enable/disable, required scope, and read-only overrides, plus upstream tool drift detection and opt-in approval (`autoEnableNewTools`).
- **Custom Endpoints (`/mcp/:slug`) & Custom Domains**
  - Built-in defaults: `/mcp` (Full Access) and `/mcp-readonly` (Read-Only).
  - **Automatic Provider Endpoints**: Every active provider is reachable at `/mcp/<provider-slug>` (for example `/mcp/server-ops` or `/mcp/memory`).
  - **Custom Endpoints**: Combine tools from any built-in or upstream provider into a custom `/mcp/:slug` endpoint with `allowlist`/`denylist` filters, read-only mode, and a tool-count warning so each client only receives the tools it needs (recommended: 10–25 tools).
  - **Custom Domains per Endpoint**: Bind custom hostnames (for example `server-ops-mcp.example.com`) to any custom endpoint. Each custom domain serves its own OAuth 2.1 issuer and RFC 9728/8414 metadata at `/mcp`, blocks the admin dashboard and `/api/v1/*` with `404`, and redirects consent back to your main `PUBLIC_URL` so you do not need extra OIDC callback URLs.
- **Authentication (OAuth 2.1, Local Login, OIDC SSO & API Keys)**
  - **Username & Password + Optional OIDC SSO**: First-boot setup creates the initial admin account using `crypto.scrypt` with per-user salts. Set `OIDC_ISSUER_URL` and `OIDC_CLIENT_ID` anytime to add an optional "Continue with OIDC" sign-in button.
  - **Built-in OAuth 2.1 Server**: Per-endpoint and per-domain RFC 9728 / RFC 8414 metadata, `/.well-known/openid-configuration`, Dynamic Client Registration (RFC 7591), Client ID Metadata Documents (`none` and RFC 7523 `private_key_jwt` with `jti` replay protection), PKCE `S256`, interactive consent screen, RFC 8707 resource isolation, refresh token rotation with reuse detection, and token revocation in the UI.
  - **Scoped API Keys (`pmcp_k_...`)**: SHA-256 hashed keys sent via `Authorization: Bearer` or `X-API-Key`. Keys can be locked to a specific `/mcp/:slug` endpoint (using its custom domain URL when configured), modules, scopes, servers, and expiration, and are blocked from `/api/v1/*` dashboard routes.
- **Audit Logging & Rate Limiting**
  - Logs tool calls, auth events (`401`/`403`, OAuth consent/tokens, refresh reuse alerts, logins), and admin changes (providers, tool policies, endpoints, API keys, server rules).
  - Records client IP (`CF-Connecting-IP` / `X-Real-IP` / `X-Forwarded-For`), User-Agent, and `X-Request-Id`, with automatic secret redaction, search, time-range/endpoint/provider filters, pagination, JSON/CSV export, and log retention (`AUDIT_RETENTION_DAYS`).
  - Per-credential and per-endpoint MCP rate limiting (`MCP_RATE_LIMIT_PER_MIN`).
- **Web Dashboard**
  - Dark, Light, and System themes, 9 accent presets plus custom color picker, Comfortable and Compact spacing, toast notifications, confirm dialogs, live updates over SSE, and pages for Dashboard, Providers, Endpoints, Tools (with an interactive Tool Playground), Access, and Audit Logs.
  - Dashboard operational cards include **Needs Attention** (actionable alerts for drifted/pending tools, expired or errored upstream OAuth, offline hosts, and expiring API keys), **Activity & Latency** (24h/7d invocation charts, Avg/P95 latency, Top Tools, Top Clients, and Provider Latency), and **Live Runtime** (active HTTP/SSE & `stdio` pools with session reset plus `exec_async` job output and cancellation).

## Quick Start (Docker Compose)

Prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR on release tags via `.github/workflows/publish-app.yml`.

```yaml
services:
  privatemcp:
    image: ghcr.io/fiand1996/privatemcp:latest
    container_name: privatemcp
    restart: unless-stopped
    ports:
      - "3400:3400"
    environment:
      - PORT=3400
      - PUBLIC_URL=https://mcp.example.com
      - DATABASE_URL=/app/data/app.db
      - JWT_SECRET=<random-32+-char-secret>
      - ENCRYPTION_KEY=<distinct-random-32+-char-secret>
      - ENABLE_LOCAL_SERVER=false
      # Optional: run local shell subprocesses as a separate OS user/group when ENABLE_LOCAL_SERVER=true
      # - LOCAL_EXEC_UID=1000
      # - LOCAL_EXEC_GID=1000
      - ENABLE_STDIO_PROVIDERS=false # set true to allow local stdio CLI MCPs
      - STDIO_IDLE_TIMEOUT_MS=300000
      - UPSTREAM_HTTP_IDLE_TIMEOUT_MS=300000
      - MCP_RATE_LIMIT_PER_MIN=120
      - AUDIT_RETENTION_DAYS=90
      # Optional: read-only API key for GET /api/v1/metrics/summary
      - METRICS_API_KEY=
      # Optional: external OIDC SSO (remove if using username/password only)
      - OIDC_PROVIDER_NAME=Authentik
      - OIDC_ISSUER_URL=https://auth.example.com/application/o/privatemcp/
      - OIDC_CLIENT_ID=<client-id>
      - OIDC_CLIENT_SECRET=<client-secret>
      - OIDC_ALLOWED_EMAILS=you@example.com
    volumes:
      - privatemcp_data:/app/data

volumes:
  privatemcp_data:
```

> **Deployment Notes:**
> - Always set `DATABASE_URL=/app/data/app.db` (absolute path inside the mounted volume) because the container starts in `/app/apps/api`.
> - `ENABLE_LOCAL_SERVER` defaults to `false`. To manage the host machine, prefer registering an SSH server targeting a dedicated unprivileged OS user; if opting in to `ENABLE_LOCAL_SERVER=true`, you can optionally set `LOCAL_EXEC_UID` and `LOCAL_EXEC_GID` so local shell subprocesses run as a separate OS user.
> - Per-server `allowedPaths`, `blockedPaths`, and `blockedCommands` rules are accident-prevention guardrails, not an OS-level shell sandbox. Path rules apply to structured file tools and `cwd`, not arbitrary shell expressions inside `exec_command` or `exec_async`.
> - The Docker image stores `npm_config_cache=/app/data/.npm` inside `/app/data` so `npx`-based `stdio` providers cache packages across container restarts.
> - **Kubernetes / Health & Metrics**: Point liveness and readiness probes to `GET /api/v1/health/ready` on port `3400` (returns `{ status: "ok", version, timestamp }`). For external status widgets or monitoring, set `METRICS_API_KEY` and query `GET /api/v1/metrics/summary` via `X-API-Key` or `Authorization: Bearer` (returns aggregate counts only; separate from `/mcp*` and admin routes). Because PrivateMCP uses SQLite WAL, deploy with `replicas: 1` and `strategy.type: Recreate`; `SIGINT`/`SIGTERM` shutdown flushes WAL (`wal_checkpoint(TRUNCATE)`) before exiting.

## Local Development

```bash
pnpm install
pnpm dev
```

- Backend API & MCP server: `http://localhost:3400`
- Frontend Vite dev server: `http://localhost:5175`

## Build & Test

```bash
pnpm lint && pnpm --filter @repo/contracts build && pnpm --filter web build && pnpm --filter api build && pnpm --filter api test
```

See [AGENTS.md](./AGENTS.md) for engineering conventions, [docs/ROADMAP.md](./docs/ROADMAP.md) for architecture notes and phase status, and [SECURITY.md](./SECURITY.md) for security reporting guidelines.

## License

Licensed under the [MIT License](./LICENSE).
