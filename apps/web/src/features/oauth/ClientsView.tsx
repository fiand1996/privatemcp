import { useCallback, useEffect, useState } from "react";
import { Ban, KeyRound, Trash2 } from "lucide-react";
import {
  SseEventType,
  type OAuthClientRecord,
  type OAuthTokenRecord,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { ConfirmDialog } from "../../common/components/ui/ConfirmDialog";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { Section } from "../../common/components/ui/Section";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { formatRelativeTime } from "../../common/lib/utils";

export function ClientsView() {
  const toast = useToast();
  const [clients, setClients] = useState<OAuthClientRecord[]>([]);
  const [tokens, setTokens] = useState<OAuthTokenRecord[]>([]);
  const [loading, setLoading] = useState(true);

  const [revokingToken, setRevokingToken] = useState<OAuthTokenRecord | null>(
    null,
  );
  const [deletingClient, setDeletingClient] =
    useState<OAuthClientRecord | null>(null);
  const [mutating, setMutating] = useState(false);

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [cRes, tRes] = await Promise.all([
        apiRequest<{ items: OAuthClientRecord[] }>("/oauth/clients"),
        apiRequest<{ items: OAuthTokenRecord[] }>("/oauth/tokens"),
      ]);
      setClients(cRes.items);
      setTokens(tRes.items);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useSSE({
    [SseEventType.TOKEN_REVOKED]: () => void loadData(true),
  });

  const handleConfirmRevoke = async () => {
    if (!revokingToken) return;
    setMutating(true);
    try {
      await apiRequest(`/oauth/tokens/${revokingToken.id}/revoke`, {
        method: "POST",
      });
      toast.success(
        "Session revoked",
        `${revokingToken.clientName} token invalidated.`,
      );
      setRevokingToken(null);
      await loadData(true);
    } catch (err: unknown) {
      toast.error(
        "Revoke failed",
        err instanceof Error ? err.message : "Failed to revoke token",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleConfirmDeleteClient = async () => {
    if (!deletingClient) return;
    setMutating(true);
    try {
      await apiRequest(`/oauth/clients/${deletingClient.clientId}`, {
        method: "DELETE",
      });
      toast.success(
        "OAuth client removed",
        `${deletingClient.clientName} and its tokens were deleted.`,
      );
      setDeletingClient(null);
      await loadData(true);
    } catch (err: unknown) {
      toast.error(
        "Delete failed",
        err instanceof Error ? err.message : "Failed to remove client",
      );
    } finally {
      setMutating(false);
    }
  };

  const now = Date.now();
  const activeTokenCount = tokens.filter(
    (t) =>
      t.revokedAt === null &&
      (t.expiresAt > now ||
        (t.refreshExpiresAt !== null && t.refreshExpiresAt > now)),
  ).length;

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="success">{activeTokenCount} active tokens</Badge>
        <Badge variant="accent">{clients.length} registered clients</Badge>
      </div>

      {/* Active & Recent Tokens */}
      <Section
        title="Issued MCP Access Tokens"
        description="Browser-authorized OAuth sessions scoped to specific endpoints and permissions."
        action={<Badge variant="default">{tokens.length} records</Badge>}
      >
        <Card variant="elevated" className="overflow-hidden p-0">
          {loading && tokens.length === 0 ? (
            <div className="p-6 space-y-3">
              <Skeleton className="h-14 w-full rounded-xl" />
              <Skeleton className="h-14 w-full rounded-xl" />
            </div>
          ) : tokens.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={<KeyRound className="h-6 w-6" />}
                title="No MCP sessions yet"
                description="When an MCP client signs in via OAuth and you approve access on the Consent screen, the session will appear here."
              />
            </div>
          ) : (
            <div className="divide-y divide-border-subtle">
              {tokens.map((tok) => {
                const isRevoked = tok.revokedAt !== null;
                const isAccessActive = !isRevoked && tok.expiresAt > now;
                const isRefreshable =
                  !isRevoked &&
                  tok.refreshExpiresAt !== null &&
                  tok.refreshExpiresAt > now;
                const canRevoke = isAccessActive || isRefreshable;
                return (
                  <div
                    key={tok.id}
                    className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 text-xs hover:bg-surface-hover/40 transition-colors"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-sm text-content-primary">
                          {tok.clientName}
                        </span>
                        <Badge
                          variant={
                            isAccessActive
                              ? "success"
                              : isRefreshable
                                ? "warning"
                                : isRevoked
                                  ? "danger"
                                  : "default"
                          }
                        >
                          {isAccessActive
                            ? "Active"
                            : isRefreshable
                              ? "Refreshable"
                              : isRevoked
                                ? "Revoked"
                                : "Expired"}
                        </Badge>
                        {tok.scopes.map((sc) => (
                          <Badge key={sc} variant="accent">
                            {sc}
                          </Badge>
                        ))}
                      </div>
                      <div className="text-[11px] text-content-muted">
                        User: {tok.userName} ({tok.userEmail || tok.userId}) ·{" "}
                        {tok.allowedServerIds.length} server(s) authorized ·
                        Last used {formatRelativeTime(tok.lastUsedAt)}
                      </div>
                    </div>
                    {canRevoke && (
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => setRevokingToken(tok)}
                      >
                        <Ban className="h-3.5 w-3.5" />
                        <span>Revoke</span>
                      </Button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </Section>

      {/* Registered Clients */}
      <Section
        title="Registered OAuth Clients"
        description="MCP clients that have connected to this gateway via OAuth."
        action={<Badge variant="default">{clients.length} clients</Badge>}
      >
        <Card variant="elevated" className="overflow-hidden p-0">
          {clients.length === 0 ? (
            <div className="py-10 text-center text-xs text-content-muted">
              No OAuth clients registered yet.
            </div>
          ) : (
            <div className="divide-y divide-border-subtle">
              {clients.map((cli) => (
                <div
                  key={cli.clientId}
                  className="flex items-center justify-between gap-4 px-5 py-4 text-xs hover:bg-surface-hover/40 transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-sm text-content-primary">
                      {cli.clientName}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-content-muted">
                      {cli.clientId} · Redirects: {cli.redirectUris.join(", ")}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Remove ${cli.clientName}`}
                    onClick={() => setDeletingClient(cli)}
                    className="h-8 w-8 shrink-0 text-content-muted hover:text-danger"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Card>
      </Section>

      <ConfirmDialog
        isOpen={Boolean(revokingToken)}
        onClose={() => setRevokingToken(null)}
        onConfirm={() => void handleConfirmRevoke()}
        title="Revoke OAuth Session"
        description={`Revoke access token for "${revokingToken?.clientName ?? ""}"? The client will need to re-authenticate.`}
        confirmLabel="Revoke Session"
        isDestructive
        isLoading={mutating}
      />

      <ConfirmDialog
        isOpen={Boolean(deletingClient)}
        onClose={() => setDeletingClient(null)}
        onConfirm={() => void handleConfirmDeleteClient()}
        title="Remove OAuth Client"
        description={`Remove "${deletingClient?.clientName ?? ""}" and revoke all of its issued tokens?`}
        confirmLabel="Remove Client"
        isDestructive
        isLoading={mutating}
      />
    </div>
  );
}
