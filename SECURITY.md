# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| ------- | --------- |
| `0.3.x` (latest) | Yes |
| Older releases | No |

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues.

Use GitHub Private Vulnerability Reporting in the **Security** tab of this repository (`Security -> Advisories -> Report a vulnerability`).

Include as much of the following as you can:

- The affected component, route, or MCP tool
- Clear steps to reproduce the issue (or a minimal proof of concept)
- The potential impact and any suggested fix

You should receive an initial acknowledgment within 72 hours. Once a fix is ready, we will coordinate disclosure and credit you if desired.

## Deployment Security Notes

When self-hosting PrivateMCP in production:

- Set distinct, random 32+ character values for `JWT_SECRET` and `ENCRYPTION_KEY`.
- Serve PrivateMCP behind HTTPS (`PUBLIC_URL=https://...`).
- Keep `ENABLE_LOCAL_SERVER=false` (the default) and `ENABLE_STDIO_PROVIDERS=false` unless you explicitly need them.
- For managing the host machine with `server-ops`, prefer registering an SSH server targeting a dedicated unprivileged OS account instead of enabling the local driver. If you opt in to `ENABLE_LOCAL_SERVER=true`, configure `LOCAL_EXEC_UID` and `LOCAL_EXEC_GID` (when the runtime can drop privileges) to run local shell subprocesses as a separate OS user.
- Treat per-server path and command rules (`allowedPaths`, `blockedPaths`, `blockedCommands`, and built-in destructive command patterns) as accident-prevention guardrails, not an OS-level security boundary or shell sandbox. Path rules apply to structured file tools and the command working directory (`cwd`), not arbitrary shell expressions inside `exec_command` or `exec_async`. Enforce real host isolation using dedicated OS accounts, SSH key/user permissions, read-only endpoints, and per-endpoint tool allowlists.
- If you enable optional OIDC SSO with a shared identity provider, configure `OIDC_ALLOWED_EMAILS` or `OIDC_ALLOWED_DOMAINS`.
- Keep `allowPrivateNetwork` disabled for public upstream MCP servers.
- For untrusted or frequently changing upstream MCP servers, set `autoEnableNewTools=false` so newly discovered or modified (drifted) tool definitions stay paused until reviewed and approved.
- Pre-mutation `file_revisions` snapshots are encrypted at rest with AES-256-GCM (raw-byte format), and SQLite database files (`app.db`, `-wal`, `-shm`) are restricted to `0600` permissions on POSIX filesystems.
