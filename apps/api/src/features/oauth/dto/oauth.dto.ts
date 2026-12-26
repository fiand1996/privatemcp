import { z } from "zod";
import { McpScope } from "@repo/contracts";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * OAuth 2.1 Section 2.3.1 redirect URI validation:
 * - Strictly rejects javascript:, data:, file:, vbscript:, fragments (#), and non-loopback http://
 * - Allows https:// URLs (e.g. https://oauth-redirect.googleusercontent.com/r/...)
 * - Allows http:// ONLY for loopback hosts (localhost, 127.0.0.1, [::1])
 */
export function isValidOAuthRedirectUri(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.hash) return false;
    if (parsed.protocol === "https:") {
      return Boolean(parsed.hostname);
    }
    if (parsed.protocol === "http:") {
      return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
    }
    return false;
  } catch {
    return false;
  }
}

export const registerClientSchema = z
  .object({
    client_name: z.string().max(255).nullish(),
    redirect_uris: z
      .array(
        z
          .string()
          .min(1)
          .max(2048)
          .refine(isValidOAuthRedirectUri, {
            message:
              "redirect_uri must use https:// or a loopback http://localhost|127.0.0.1|[::1] URI without fragment",
          }),
      )
      .min(1)
      .max(10),
    grant_types: z.array(z.string()).nullish(),
    response_types: z.array(z.string()).nullish(),
    token_endpoint_auth_method: z.string().nullish(),
    scope: z.string().nullish(),
  })
  .passthrough();

export const consentDecisionSchema = z.object({
  consentId: z.string().min(1),
  approved: z.boolean(),
  scopes: z.array(z.nativeEnum(McpScope)).default([McpScope.READ]),
  allowedServerIds: z.array(z.string()).default([]),
});

export const tokenRequestSchema = z.object({
  grant_type: z.enum(["authorization_code", "refresh_token"]),
  code: z.string().optional(),
  redirect_uri: z.string().optional(),
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
  code_verifier: z.string().optional(),
  refresh_token: z.string().optional(),
  resource: z.string().optional(),
});

export type RegisterClientInput = z.infer<typeof registerClientSchema>;
export type ConsentDecisionInput = z.infer<typeof consentDecisionSchema>;
export type TokenRequestInput = z.infer<typeof tokenRequestSchema>;
