# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| ------- | --------- |
| `0.1.x` (latest) | Yes |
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
- Keep `ENABLE_LOCAL_SERVER=false` and `ENABLE_STDIO_PROVIDERS=false` unless you explicitly need them.
- If you enable optional OIDC SSO with a shared identity provider, configure `OIDC_ALLOWED_EMAILS` or `OIDC_ALLOWED_DOMAINS`.
- Review per-server path/command rules and keep `allowPrivateNetwork` disabled for public upstream MCP servers.
