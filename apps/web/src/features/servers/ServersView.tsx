import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Plus,
  RefreshCw,
  Server as ServerIcon,
  Shield,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  ServerAuthType,
  ServerDriver,
  ServerStatus,
  SseEventType,
  type ServerRecord,
  type ServerTestResult,
} from "@repo/contracts";
import { apiRequest } from "../../common/lib/api-client";
import { useSSE } from "../../common/hooks/useSSE";
import { useToast } from "../../common/context/ToastContext";
import { Badge } from "../../common/components/ui/Badge";
import { Button } from "../../common/components/ui/Button";
import { Card } from "../../common/components/ui/Card";
import { ConfirmDialog } from "../../common/components/ui/ConfirmDialog";
import { EmptyState } from "../../common/components/ui/EmptyState";
import { Input, Textarea } from "../../common/components/ui/Input";
import { Modal } from "../../common/components/ui/Modal";
import { PageHeader } from "../../common/components/ui/Section";
import { Skeleton } from "../../common/components/ui/Skeleton";
import { formatRelativeTime } from "../../common/lib/utils";

export function ServersView() {
  const toast = useToast();
  const [servers, setServers] = useState<ServerRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);

  const [policyServer, setPolicyServer] = useState<ServerRecord | null>(null);
  const [policyEnabled, setPolicyEnabled] = useState(true);
  const [policyAllowedPaths, setPolicyAllowedPaths] = useState("");
  const [policyBlockedPaths, setPolicyBlockedPaths] = useState("");
  const [policyBlockedCommands, setPolicyBlockedCommands] = useState("");
  const [policySaving, setPolicySaving] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);

  const [testingId, setTestingId] = useState<string | null>(null);
  const [testFeedback, setTestFeedback] = useState<
    Record<string, ServerTestResult>
  >({});

  const [deletingServer, setDeletingServer] = useState<ServerRecord | null>(
    null,
  );
  const [deleting, setDeleting] = useState(false);

  // Create form state
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [driver, setDriver] = useState<ServerDriver>(ServerDriver.SSH);
  const [host, setHost] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [authType, setAuthType] = useState<ServerAuthType>(
    ServerAuthType.PRIVATE_KEY,
  );
  const [credential, setCredential] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [tagsText, setTagsText] = useState("");
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const loadServers = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await apiRequest<{ items: ServerRecord[] }>("/servers");
      setServers(res.items);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadServers();
  }, [loadServers]);

  useSSE({
    [SseEventType.SERVER_STATUS_UPDATED]: () => void loadServers(true),
  });

  const resetForm = () => {
    setName("");
    setDescription("");
    setDriver(ServerDriver.SSH);
    setHost("");
    setPort("22");
    setUsername("root");
    setAuthType(ServerAuthType.PRIVATE_KEY);
    setCredential("");
    setPassphrase("");
    setTagsText("");
    setFormError(null);
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      await apiRequest("/servers", {
        method: "POST",
        body: JSON.stringify({
          name,
          description: description || undefined,
          driver,
          host: driver === ServerDriver.SSH ? host : "127.0.0.1",
          port: driver === ServerDriver.SSH ? Number(port) || 22 : undefined,
          username: driver === ServerDriver.SSH ? username : undefined,
          authType:
            driver === ServerDriver.SSH ? authType : ServerAuthType.NONE,
          credential: driver === ServerDriver.SSH ? credential : undefined,
          passphrase:
            driver === ServerDriver.SSH && passphrase ? passphrase : undefined,
          tags: tagsText
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
        }),
      });
      toast.success("Server registered", `${name} added to server-ops.`);
      setModalOpen(false);
      resetForm();
      await loadServers(true);
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to create server";
      setFormError(msg);
      toast.error("Registration failed", msg);
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (srv: ServerRecord) => {
    setTestingId(srv.id);
    try {
      const result = await apiRequest<ServerTestResult>(
        `/servers/${srv.id}/test`,
        { method: "POST" },
      );
      setTestFeedback((prev) => ({ ...prev, [srv.id]: result }));
      if (result.ok) {
        toast.success(
          "Connection verified",
          `${srv.name} responded in ${result.latencyMs}ms.`,
        );
      } else {
        toast.error(
          "Connection failed",
          result.error || `Could not reach ${srv.name}.`,
        );
      }
      await loadServers(true);
    } finally {
      setTestingId(null);
    }
  };

  const handleToggleEnabled = async (srv: ServerRecord) => {
    await apiRequest(`/servers/${srv.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: !srv.enabled }),
    });
    toast.info(
      srv.enabled ? "Server disabled" : "Server enabled",
      `${srv.name} updated.`,
    );
    await loadServers(true);
  };

  const handleConfirmDelete = async () => {
    if (!deletingServer) return;
    setDeleting(true);
    try {
      await apiRequest(`/servers/${deletingServer.id}`, { method: "DELETE" });
      toast.success("Server deleted", `${deletingServer.name} removed.`);
      setDeletingServer(null);
      await loadServers(true);
    } catch (err: unknown) {
      toast.error(
        "Delete failed",
        err instanceof Error ? err.message : "Failed to delete server",
      );
    } finally {
      setDeleting(false);
    }
  };

  const openPolicyModal = (srv: ServerRecord) => {
    setPolicyServer(srv);
    setPolicyEnabled(srv.guardrailsEnabled);
    setPolicyAllowedPaths(srv.allowedPaths.join("\n"));
    setPolicyBlockedPaths(srv.blockedPaths.join("\n"));
    setPolicyBlockedCommands(srv.blockedCommands.join("\n"));
    setPolicyError(null);
  };

  const handleSavePolicy = async (e: FormEvent) => {
    e.preventDefault();
    if (!policyServer) return;
    setPolicySaving(true);
    setPolicyError(null);
    const parseLines = (raw: string) =>
      raw
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
    try {
      await apiRequest(`/servers/${policyServer.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          guardrailsEnabled: policyEnabled,
          allowedPaths: parseLines(policyAllowedPaths),
          blockedPaths: parseLines(policyBlockedPaths),
          blockedCommands: parseLines(policyBlockedCommands),
        }),
      });
      toast.success(
        "Rules updated",
        `Path and command rules saved for ${policyServer.name}.`,
      );
      setPolicyServer(null);
      await loadServers(true);
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "Failed to save rules";
      setPolicyError(msg);
      toast.error("Save failed", msg);
    } finally {
      setPolicySaving(false);
    }
  };

  return (
    <div className="max-w-6xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
      <Link
        to="/providers"
        className="inline-flex items-center gap-1.5 text-xs font-medium text-content-secondary transition-colors hover:text-accent"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        <span>Back to Providers</span>
        <span className="text-content-muted">/</span>
        <code className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-[11px] text-content-primary">
          server-ops
        </code>
      </Link>

      <PageHeader
        title={
          <>
            <ServerIcon className="h-6 w-6 text-accent" />
            <span>Managed Hosts</span>
          </>
        }
        description="Local and remote SSH hosts with path and command rules for server-ops."
        action={
          <Button size="sm" onClick={() => setModalOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>Add Server</span>
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="default">{servers.length} total</Badge>
        <Badge variant="success">
          {servers.filter((s) => s.status === ServerStatus.ONLINE).length}{" "}
          online
        </Badge>
        <Badge variant="accent">
          {servers.filter((s) => s.enabled).length} enabled
        </Badge>
      </div>

      {loading && servers.length === 0 ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <Skeleton className="h-52 rounded-2xl" />
          <Skeleton className="h-52 rounded-2xl" />
        </div>
      ) : servers.length === 0 ? (
        <EmptyState
          icon={<ServerIcon className="h-6 w-6" />}
          title="No servers registered"
          description="Add a local host or remote SSH server to use with server-ops."
          actionLabel="Add Server"
          onAction={() => setModalOpen(true)}
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {servers.map((srv) => {
            const fb = testFeedback[srv.id];
            return (
              <Card key={srv.id} className="flex flex-col justify-between gap-4">
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <h3 className="truncate text-sm font-semibold text-content-primary">
                          {srv.name}
                        </h3>
                        <Badge
                          variant={
                            srv.status === ServerStatus.ONLINE
                              ? "success"
                              : srv.status === ServerStatus.ERROR
                                ? "danger"
                                : "default"
                          }
                        >
                          {srv.status}
                        </Badge>
                      </div>
                      <p className="mt-0.5 font-mono text-xs text-content-muted">
                        {srv.driver === ServerDriver.LOCAL
                          ? "Local host"
                          : `ssh://${srv.username}@${srv.host}:${srv.port ?? 22}`}
                      </p>
                    </div>
                    <Badge variant={srv.enabled ? "accent" : "default"}>
                      {srv.enabled ? "Enabled" : "Disabled"}
                    </Badge>
                  </div>

                  {srv.description && (
                    <p className="text-xs text-content-secondary">
                      {srv.description}
                    </p>
                  )}

                  {srv.osInfo && (
                    <div className="rounded-xl border border-border-subtle bg-canvas px-3 py-2 font-mono text-[11px] text-content-secondary">
                      {srv.osInfo}
                    </div>
                  )}

                  {srv.lastError && (
                    <div className="rounded-xl border border-danger-border bg-danger-subtle px-3 py-2 text-[11px] text-danger">
                      {srv.lastError}
                    </div>
                  )}

                  {fb && (
                    <div className="flex items-center gap-1.5 text-[11px] text-content-secondary">
                      {fb.ok ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5 text-danger" />
                      )}
                      <span>
                        {fb.ok
                          ? `Connected in ${fb.latencyMs}ms (${fb.hostname})`
                          : `Failed in ${fb.latencyMs}ms`}
                      </span>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-1.5">
                    <Badge
                      variant={srv.guardrailsEnabled ? "success" : "warning"}
                    >
                      <Shield className="h-3 w-3" />
                      {srv.guardrailsEnabled ? "Rules On" : "Rules Off"}
                    </Badge>
                    {srv.allowedPaths.length > 0 && (
                      <Badge variant="info">
                        {srv.allowedPaths.length} allowed path(s)
                      </Badge>
                    )}
                    {srv.tags.map((tag) => (
                      <Badge key={tag} variant="default">
                        #{tag}
                      </Badge>
                    ))}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-3">
                  <span className="text-[11px] text-content-muted">
                    Checked {formatRelativeTime(srv.lastCheckedAt)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => openPolicyModal(srv)}
                    >
                      <Shield className="h-3.5 w-3.5" />
                      <span>Policy</span>
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={testingId === srv.id}
                      onClick={() => void handleTest(srv)}
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${testingId === srv.id ? "animate-spin" : ""}`}
                      />
                      <span>Test</span>
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => void handleToggleEnabled(srv)}
                    >
                      {srv.enabled ? "Disable" : "Enable"}
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Delete ${srv.name}`}
                      onClick={() => setDeletingServer(srv)}
                      className="h-8 w-8 text-content-muted hover:text-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {/* Add Server Modal */}
      <Modal
        isOpen={modalOpen}
        title="Add Server"
        description="Credentials are encrypted at rest with AES-256-GCM."
        maxWidth="lg"
        onClose={() => {
          setModalOpen(false);
          resetForm();
        }}
      >
        <form onSubmit={handleCreate} className="space-y-4">
          {formError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Server Name"
              placeholder="prod-web-01"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-content-secondary">
                Driver
              </label>
              <select
                value={driver}
                onChange={(e) => setDriver(e.target.value as ServerDriver)}
                className="w-full rounded-[14px] border border-border-default bg-surface px-3.5 py-2.5 text-sm text-content-primary focus:border-accent focus:outline-none"
              >
                <option value={ServerDriver.SSH}>Remote SSH</option>
                <option value={ServerDriver.LOCAL}>Local Host</option>
              </select>
            </div>
          </div>

          <Input
            label="Description (optional)"
            placeholder="Ubuntu 24.04 production app server"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />

          {driver === ServerDriver.SSH && (
            <div className="space-y-3 rounded-2xl border border-border-subtle bg-canvas p-4">
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <Input
                    label="Host / IP"
                    placeholder="10.0.0.15"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                    required
                  />
                </div>
                <Input
                  label="Port"
                  type="number"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Input
                  label="SSH Username"
                  placeholder="ubuntu"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                />
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-content-secondary">
                    Auth Method
                  </label>
                  <select
                    value={authType}
                    onChange={(e) =>
                      setAuthType(e.target.value as ServerAuthType)
                    }
                    className="w-full rounded-[14px] border border-border-default bg-surface px-3.5 py-2.5 text-sm text-content-primary focus:border-accent focus:outline-none"
                  >
                    <option value={ServerAuthType.PRIVATE_KEY}>
                      Private Key (PEM/OpenSSH)
                    </option>
                    <option value={ServerAuthType.PASSWORD}>Password</option>
                  </select>
                </div>
              </div>

              {authType === ServerAuthType.PRIVATE_KEY ? (
                <>
                  <Textarea
                    label="SSH Private Key"
                    rows={4}
                    className="font-mono text-xs"
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    value={credential}
                    onChange={(e) => setCredential(e.target.value)}
                    required
                  />
                  <Input
                    label="Key Passphrase (optional)"
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                </>
              ) : (
                <Input
                  label="SSH Password"
                  type="password"
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  required
                />
              )}
            </div>
          )}

          <Input
            label="Tags (comma separated)"
            placeholder="production, web, singapore"
            value={tagsText}
            onChange={(e) => setTagsText(e.target.value)}
          />

          <div className="flex justify-end gap-2 border-t border-border-subtle pt-4">
            <Button
              type="button"
              variant="ghost"
              onClick={() => setModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" isLoading={saving}>
              Save Server
            </Button>
          </div>
        </form>
      </Modal>

      {/* Path & Command Rules Modal */}
      <Modal
        isOpen={Boolean(policyServer)}
        title={`Path & Command Rules — ${policyServer?.name ?? ""}`}
        description="Operational guardrails for structured file tools, working directories, and common destructive commands. These rules are not an OS shell sandbox; path rules do not restrict shell expressions inside exec_command or exec_async."
        maxWidth="2xl"
        onClose={() => setPolicyServer(null)}
      >
        <form onSubmit={handleSavePolicy} className="space-y-4">
          {policyError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-danger-border bg-danger-subtle px-3.5 py-2.5 text-xs text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{policyError}</span>
            </div>
          )}

          <label className="flex items-center justify-between gap-3 rounded-2xl border border-border-default bg-surface px-4 py-3 text-xs cursor-pointer">
            <div>
              <div className="font-semibold text-content-primary">
                Enable Path &amp; Command Rules
              </div>
              <div className="mt-0.5 text-[11px] text-content-muted">
                Blocks common destructive command patterns and enforces your
                path rules (file tools and cwd) and custom command patterns
                below. Use dedicated OS user permissions for hard isolation.
              </div>
            </div>
            <input
              type="checkbox"
              checked={policyEnabled}
              onChange={(e) => setPolicyEnabled(e.target.checked)}
              className="h-4 w-4 accent-accent"
            />
          </label>

          <Textarea
            label="Allowed Paths (one prefix per line; leave empty to allow all non-blocked paths)"
            rows={3}
            className="font-mono text-xs"
            placeholder={"/opt/apps\n/var/log\n/etc/nginx"}
            value={policyAllowedPaths}
            onChange={(e) => setPolicyAllowedPaths(e.target.value)}
          />

          <Textarea
            label="Blocked Paths (one path/substring per line; always takes priority)"
            rows={3}
            className="font-mono text-xs"
            placeholder={
              "/etc/shadow\n/etc/gshadow\n/.ssh/id_\n/.ssh/authorized_keys"
            }
            value={policyBlockedPaths}
            onChange={(e) => setPolicyBlockedPaths(e.target.value)}
          />

          <Textarea
            label="Custom Blocked Command Patterns (one regex/substring per line)"
            rows={3}
            className="font-mono text-xs"
            placeholder={"^sudo\\b\nshutdown|reboot"}
            value={policyBlockedCommands}
            onChange={(e) => setPolicyBlockedCommands(e.target.value)}
          />

          <div className="flex justify-end gap-2 border-t border-border-subtle pt-4">
            <Button
              type="button"
              variant="ghost"
              onClick={() => setPolicyServer(null)}
            >
              Cancel
            </Button>
            <Button type="submit" isLoading={policySaving}>
              Save Rules
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        isOpen={Boolean(deletingServer)}
        onClose={() => setDeletingServer(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete Server"
        description={`Remove "${deletingServer?.name ?? ""}" from PrivateMCP? Its encrypted credentials will be deleted permanently.`}
        confirmLabel="Delete Server"
        isDestructive
        isLoading={deleting}
      />
    </div>
  );
}
