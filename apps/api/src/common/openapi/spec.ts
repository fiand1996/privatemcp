import { CONFIG } from "../config/index.js";

export function buildOpenApiSpec() {
  return {
    openapi: "3.1.0",
    info: {
      title: "PrivateMCP API",
      version: CONFIG.APP_VERSION,
      description:
        "Self-hosted MCP Gateway API with OAuth 2.1, optional OIDC SSO, and scoped API keys.",
    },
    servers: [{ url: CONFIG.PUBLIC_URL }],
    paths: {
      "/.well-known/oauth-protected-resource": {
        get: { summary: "RFC 9728 Protected Resource Metadata (/mcp)", tags: ["OAuth 2.1"] },
      },
      "/.well-known/oauth-protected-resource/mcp-readonly": {
        get: { summary: "RFC 9728 Protected Resource Metadata (/mcp-readonly)", tags: ["OAuth 2.1"] },
      },
      "/.well-known/oauth-authorization-server": {
        get: { summary: "RFC 8414 Authorization Server Metadata", tags: ["OAuth 2.1"] },
      },
      "/oauth/register": {
        post: { summary: "RFC 7591 Dynamic Client Registration", tags: ["OAuth 2.1"] },
      },
      "/oauth/authorize": {
        get: { summary: "OAuth 2.1 Authorization Code + PKCE S256", tags: ["OAuth 2.1"] },
      },
      "/oauth/token": {
        post: { summary: "OAuth 2.1 Token Exchange & Refresh Rotation", tags: ["OAuth 2.1"] },
      },
      "/mcp": {
        post: { summary: "MCP Streamable HTTP Endpoint (Read/Write/Exec)", tags: ["MCP"] },
      },
      "/mcp-readonly": {
        post: { summary: "MCP Streamable HTTP Endpoint (Read-Only)", tags: ["MCP"] },
      },
      "/mcp/{slug}": {
        post: { summary: "Custom or Provider-Scoped MCP Streamable HTTP Endpoint", tags: ["MCP"] },
      },
      "/api/v1/health/ready": {
        get: { summary: "Health readiness probe", tags: ["Health"] },
      },
      "/api/v1/metrics/summary": {
        get: { summary: "Aggregate read-only metrics summary", tags: ["Health"] },
      },
      "/api/v1/auth/config": {
        get: { summary: "Get authentication configuration (setup status and OIDC)", tags: ["Auth"] },
      },
      "/api/v1/auth/setup": {
        post: { summary: "Create the initial administrator account on first boot", tags: ["Auth"] },
      },
      "/api/v1/auth/login": {
        post: { summary: "Sign in with username/email and password", tags: ["Auth"] },
      },
      "/api/v1/auth/oidc/login": {
        get: { summary: "Initiate OIDC Authorization Code PKCE login", tags: ["Auth"] },
      },
      "/api/v1/auth/me": {
        get: { summary: "Get current authenticated user profile", tags: ["Auth"] },
      },
      "/api/v1/servers": {
        get: { summary: "List registered servers", tags: ["Servers"] },
        post: { summary: "Register a Local or SSH server", tags: ["Servers"] },
      },
      "/api/v1/servers/{id}/test": {
        post: { summary: "Test server connectivity", tags: ["Servers"] },
      },
      "/api/v1/oauth/clients": {
        get: { summary: "List registered OAuth 2.1 clients", tags: ["OAuth Admin"] },
      },
      "/api/v1/oauth/tokens": {
        get: { summary: "List issued MCP tokens", tags: ["OAuth Admin"] },
      },
      "/api/v1/oauth/tokens/{tokenId}/revoke": {
        post: { summary: "Revoke an active MCP token", tags: ["OAuth Admin"] },
      },
      "/api/v1/api-keys": {
        get: { summary: "List scoped MCP API keys", tags: ["API Keys"] },
        post: { summary: "Create a scoped MCP API key", tags: ["API Keys"] },
      },
      "/api/v1/api-keys/{id}/revoke": {
        post: { summary: "Revoke an active MCP API key", tags: ["API Keys"] },
      },
      "/api/v1/api-keys/{id}": {
        delete: { summary: "Delete an MCP API key", tags: ["API Keys"] },
      },
      "/api/v1/providers": {
        get: { summary: "List built-in modules and upstream MCP servers", tags: ["Providers"] },
        post: { summary: "Register an upstream HTTP/SSE or stdio MCP server", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}": {
        get: { summary: "Get upstream provider details and discovered tools", tags: ["Providers"] },
        patch: { summary: "Update an upstream MCP provider", tags: ["Providers"] },
        delete: { summary: "Delete an upstream MCP provider", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}/sync": {
        post: { summary: "Connect to upstream MCP server and sync tool list", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}/tools": {
        patch: { summary: "Update per-tool enable, scope, and read-only policies", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}/tools/approve": {
        post: { summary: "Approve pending or drifted upstream tools", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}/oauth/authorize": {
        post: { summary: "Start OAuth 2.1 authorization code + PKCE flow for an upstream provider", tags: ["Providers"] },
      },
      "/api/v1/providers/oauth/callback": {
        get: { summary: "Handle browser redirect callback for upstream provider OAuth 2.1", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}/oauth/disconnect": {
        post: { summary: "Disconnect and clear stored OAuth 2.1 tokens for an upstream provider", tags: ["Providers"] },
      },
      "/api/v1/providers/{id}/pool/evict": {
        post: {
          summary: "Evict active HTTP/SSE or stdio pooled sessions for an upstream provider",
          tags: ["Providers"],
        },
      },
      "/api/v1/tools/test": {
        post: { summary: "Invoke a built-in or upstream MCP tool through the policy and audit pipeline", tags: ["Tools"] },
      },
      "/api/v1/endpoints": {
        get: { summary: "List default, automatic provider, and custom MCP endpoints", tags: ["Endpoints"] },
        post: { summary: "Create a custom MCP endpoint", tags: ["Endpoints"] },
      },
      "/api/v1/endpoints/{id}": {
        patch: { summary: "Update a custom MCP endpoint", tags: ["Endpoints"] },
        delete: { summary: "Delete a custom MCP endpoint", tags: ["Endpoints"] },
      },
      "/api/v1/audit": {
        get: { summary: "Query audit log entries", tags: ["Audit"] },
      },
      "/api/v1/audit/export": {
        get: { summary: "Export audit log entries as JSON or CSV", tags: ["Audit"] },
      },
      "/api/v1/events/stream": {
        get: { summary: "Server-Sent Events (SSE) live stream", tags: ["Events"] },
      },
      "/api/v1/jobs": {
        get: { summary: "List running and recent background exec_async jobs", tags: ["Jobs"] },
      },
      "/api/v1/jobs/{id}": {
        get: { summary: "Inspect background job details and stdout/stderr output", tags: ["Jobs"] },
      },
      "/api/v1/jobs/{id}/cancel": {
        post: { summary: "Cancel a running background job", tags: ["Jobs"] },
      },
      "/api/v1/dashboard/summary": {
        get: { summary: "Aggregated dashboard summary", tags: ["Dashboard"] },
      },
      "/api/v1/dashboard/analytics": {
        get: {
          summary:
            "Tool call traffic buckets, latency percentiles, top tools, and top clients (range=24h|7d)",
          tags: ["Dashboard"],
        },
      },
      "/api/v1/dashboard/runtime": {
        get: {
          summary:
            "Live runtime snapshot of active upstream HTTP/SSE sessions, stdio processes, and background jobs",
          tags: ["Dashboard"],
        },
      },
    },
  };
}
