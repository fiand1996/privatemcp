export enum ServerDriver {
  LOCAL = "local",
  SSH = "ssh",
}

export const SERVER_DRIVERS = [ServerDriver.LOCAL, ServerDriver.SSH] as const;

export enum ServerAuthType {
  NONE = "none",
  PRIVATE_KEY = "private_key",
  PASSWORD = "password",
}

export const SERVER_AUTH_TYPES = [
  ServerAuthType.NONE,
  ServerAuthType.PRIVATE_KEY,
  ServerAuthType.PASSWORD,
] as const;

export enum ServerStatus {
  ONLINE = "online",
  OFFLINE = "offline",
  UNKNOWN = "unknown",
  ERROR = "error",
}

export const SERVER_STATUSES = [
  ServerStatus.ONLINE,
  ServerStatus.OFFLINE,
  ServerStatus.UNKNOWN,
  ServerStatus.ERROR,
] as const;

export enum McpScope {
  READ = "mcp:read",
  WRITE = "mcp:write",
  EXEC = "mcp:exec",
  ADMIN = "mcp:admin",
}

export const MCP_SCOPES = [
  McpScope.READ,
  McpScope.WRITE,
  McpScope.EXEC,
  McpScope.ADMIN,
] as const;

export enum AuditStatus {
  SUCCESS = "success",
  ERROR = "error",
  DENIED = "denied",
}

export const AUDIT_STATUSES = [
  AuditStatus.SUCCESS,
  AuditStatus.ERROR,
  AuditStatus.DENIED,
] as const;

export enum AuditCategory {
  TOOL_CALL = "tool_call",
  AUTH_ACCESS = "auth_access",
  ADMIN_MUTATION = "admin_mutation",
}

export const AUDIT_CATEGORIES = [
  AuditCategory.TOOL_CALL,
  AuditCategory.AUTH_ACCESS,
  AuditCategory.ADMIN_MUTATION,
] as const;

export enum AuditAuthType {
  OAUTH = "oauth",
  API_KEY = "api_key",
  SESSION = "session",
  ANONYMOUS = "anonymous",
}

export const AUDIT_AUTH_TYPES = [
  AuditAuthType.OAUTH,
  AuditAuthType.API_KEY,
  AuditAuthType.SESSION,
  AuditAuthType.ANONYMOUS,
] as const;

export enum UserRole {
  ADMIN = "admin",
  OPERATOR = "operator",
  VIEWER = "viewer",
}

export const USER_ROLES = [
  UserRole.ADMIN,
  UserRole.OPERATOR,
  UserRole.VIEWER,
] as const;

export enum SseEventType {
  CONNECTED = "connected",
  AUDIT_LOG_CREATED = "audit.log.created",
  SERVER_STATUS_UPDATED = "server.status.updated",
  TOKEN_REVOKED = "token.revoked",
  API_KEY_UPDATED = "api_key.updated",
  PROVIDER_UPDATED = "provider.updated",
  ENDPOINT_UPDATED = "endpoint.updated",
  JOB_UPDATED = "job.updated",
}

export const SSE_EVENT_TYPES = [
  SseEventType.CONNECTED,
  SseEventType.AUDIT_LOG_CREATED,
  SseEventType.SERVER_STATUS_UPDATED,
  SseEventType.TOKEN_REVOKED,
  SseEventType.API_KEY_UPDATED,
  SseEventType.PROVIDER_UPDATED,
  SseEventType.ENDPOINT_UPDATED,
  SseEventType.JOB_UPDATED,
] as const;

export enum McpAuthType {
  OAUTH = "oauth",
  API_KEY = "api_key",
}

export const MCP_AUTH_TYPES = [McpAuthType.OAUTH, McpAuthType.API_KEY] as const;

export enum McpProviderKind {
  BUILTIN = "builtin",
  UPSTREAM_HTTP = "upstream_http",
  UPSTREAM_STDIO = "upstream_stdio",
}

export const MCP_PROVIDER_KINDS = [
  McpProviderKind.BUILTIN,
  McpProviderKind.UPSTREAM_HTTP,
  McpProviderKind.UPSTREAM_STDIO,
] as const;

export enum UpstreamTransport {
  STREAMABLE_HTTP = "streamable_http",
  SSE = "sse",
  STDIO = "stdio",
}

export const UPSTREAM_TRANSPORTS = [
  UpstreamTransport.STREAMABLE_HTTP,
  UpstreamTransport.SSE,
  UpstreamTransport.STDIO,
] as const;

export enum UpstreamAuthType {
  NONE = "none",
  BEARER = "bearer",
  API_KEY_HEADER = "api_key_header",
  CUSTOM_HEADERS = "custom_headers",
  OAUTH2_CLIENT_CREDENTIALS = "oauth2_client_credentials",
  OAUTH2_AUTH_CODE = "oauth2_auth_code",
}

export const UPSTREAM_AUTH_TYPES = [
  UpstreamAuthType.NONE,
  UpstreamAuthType.BEARER,
  UpstreamAuthType.API_KEY_HEADER,
  UpstreamAuthType.CUSTOM_HEADERS,
  UpstreamAuthType.OAUTH2_CLIENT_CREDENTIALS,
  UpstreamAuthType.OAUTH2_AUTH_CODE,
] as const;

export enum UpstreamOAuthStatus {
  NOT_CONFIGURED = "not_configured",
  PENDING_AUTHORIZATION = "pending_authorization",
  CONNECTED = "connected",
  EXPIRED = "expired",
  ERROR = "error",
}

export const UPSTREAM_OAUTH_STATUSES = [
  UpstreamOAuthStatus.NOT_CONFIGURED,
  UpstreamOAuthStatus.PENDING_AUTHORIZATION,
  UpstreamOAuthStatus.CONNECTED,
  UpstreamOAuthStatus.EXPIRED,
  UpstreamOAuthStatus.ERROR,
] as const;

export enum ProviderStatus {
  ONLINE = "online",
  OFFLINE = "offline",
  ERROR = "error",
  UNKNOWN = "unknown",
}

export const PROVIDER_STATUSES = [
  ProviderStatus.ONLINE,
  ProviderStatus.OFFLINE,
  ProviderStatus.ERROR,
  ProviderStatus.UNKNOWN,
] as const;

export enum ToolPrefixMode {
  AUTO = "auto",
  ALWAYS = "always",
  NEVER = "never",
}

export const TOOL_PREFIX_MODES = [
  ToolPrefixMode.AUTO,
  ToolPrefixMode.ALWAYS,
  ToolPrefixMode.NEVER,
] as const;

export enum UpstreamToolReviewStatus {
  APPROVED = "approved",
  PENDING_APPROVAL = "pending_approval",
  DRIFTED = "drifted",
}

export const UPSTREAM_TOOL_REVIEW_STATUSES = [
  UpstreamToolReviewStatus.APPROVED,
  UpstreamToolReviewStatus.PENDING_APPROVAL,
  UpstreamToolReviewStatus.DRIFTED,
] as const;

export enum ToolDriftChangeKind {
  TITLE = "title",
  DESCRIPTION = "description",
  INPUT_SCHEMA = "input_schema",
  ANNOTATIONS = "annotations",
}

export const TOOL_DRIFT_CHANGE_KINDS = [
  ToolDriftChangeKind.TITLE,
  ToolDriftChangeKind.DESCRIPTION,
  ToolDriftChangeKind.INPUT_SCHEMA,
  ToolDriftChangeKind.ANNOTATIONS,
] as const;

export enum EndpointToolFilterMode {
  ALL = "all",
  ALLOWLIST = "allowlist",
  DENYLIST = "denylist",
}

export const ENDPOINT_TOOL_FILTER_MODES = [
  EndpointToolFilterMode.ALL,
  EndpointToolFilterMode.ALLOWLIST,
  EndpointToolFilterMode.DENYLIST,
] as const;

export enum JobStatus {
  RUNNING = "running",
  COMPLETED = "completed",
  FAILED = "failed",
  CANCELLED = "cancelled",
  TIMED_OUT = "timed_out",
}

export const JOB_STATUSES = [
  JobStatus.RUNNING,
  JobStatus.COMPLETED,
  JobStatus.FAILED,
  JobStatus.CANCELLED,
  JobStatus.TIMED_OUT,
] as const;

export enum ThemeMode {
  DARK = "dark",
  LIGHT = "light",
  SYSTEM = "system",
}

export const THEME_MODES = [
  ThemeMode.DARK,
  ThemeMode.LIGHT,
  ThemeMode.SYSTEM,
] as const;

export enum AccentPreset {
  BLUE = "blue",
  CYAN = "cyan",
  EMERALD = "emerald",
  INDIGO = "indigo",
  VIOLET = "violet",
  AMBER = "amber",
  ROSE = "rose",
  SAGE = "sage",
  MONOCHROME = "monochrome",
  CUSTOM = "custom",
}

export const ACCENT_PRESETS = [
  AccentPreset.BLUE,
  AccentPreset.CYAN,
  AccentPreset.EMERALD,
  AccentPreset.INDIGO,
  AccentPreset.VIOLET,
  AccentPreset.AMBER,
  AccentPreset.ROSE,
  AccentPreset.SAGE,
  AccentPreset.MONOCHROME,
  AccentPreset.CUSTOM,
] as const;

export enum UiDensity {
  COMFORTABLE = "comfortable",
  COMPACT = "compact",
}

export const UI_DENSITIES = [
  UiDensity.COMFORTABLE,
  UiDensity.COMPACT,
] as const;

export enum DashboardAttentionKind {
  PROVIDER_TOOL_DRIFT = "provider_tool_drift",
  PROVIDER_TOOLS_PENDING = "provider_tools_pending",
  PROVIDER_OAUTH_EXPIRED = "provider_oauth_expired",
  PROVIDER_OAUTH_ERROR = "provider_oauth_error",
  PROVIDER_OAUTH_PENDING = "provider_oauth_pending",
  PROVIDER_ERROR = "provider_error",
  SERVER_OFFLINE = "server_offline",
  API_KEY_EXPIRING = "api_key_expiring",
}

export const DASHBOARD_ATTENTION_KINDS = [
  DashboardAttentionKind.PROVIDER_TOOL_DRIFT,
  DashboardAttentionKind.PROVIDER_TOOLS_PENDING,
  DashboardAttentionKind.PROVIDER_OAUTH_EXPIRED,
  DashboardAttentionKind.PROVIDER_OAUTH_ERROR,
  DashboardAttentionKind.PROVIDER_OAUTH_PENDING,
  DashboardAttentionKind.PROVIDER_ERROR,
  DashboardAttentionKind.SERVER_OFFLINE,
  DashboardAttentionKind.API_KEY_EXPIRING,
] as const;

export enum DashboardAttentionSeverity {
  DANGER = "danger",
  WARNING = "warning",
  INFO = "info",
}

export const DASHBOARD_ATTENTION_SEVERITIES = [
  DashboardAttentionSeverity.DANGER,
  DashboardAttentionSeverity.WARNING,
  DashboardAttentionSeverity.INFO,
] as const;

export enum DashboardAnalyticsRange {
  LAST_24H = "24h",
  LAST_7D = "7d",
}

export const DASHBOARD_ANALYTICS_RANGES = [
  DashboardAnalyticsRange.LAST_24H,
  DashboardAnalyticsRange.LAST_7D,
] as const;
