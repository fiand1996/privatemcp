import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Blocks,
  KeyRound,
  LayoutDashboard,
  LayoutGrid,
  Route,
  Terminal,
} from "lucide-react";

interface SidebarProps {
  mobileOpen: boolean;
  onNavigate: () => void;
  sseConnected: boolean;
  serverOnline: boolean | null;
  serverVersion: string | null;
  oidcEnabled: boolean;
}

const primaryNavItems = [
  { path: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { path: "/providers", label: "Providers", icon: Blocks },
  { path: "/endpoints", label: "Endpoints", icon: Route },
  { path: "/tools", label: "Tools", icon: LayoutGrid },
  { path: "/access", label: "Access", icon: KeyRound },
  { path: "/audit", label: "Audit Logs", icon: Terminal },
];

function formatVersionBadge(version?: string | null): string {
  const fallback =
    typeof __APP_VERSION__ === "string" && __APP_VERSION__ !== "0.0.0"
      ? __APP_VERSION__
      : "0.1.0";
  const resolved = version || fallback;
  return resolved.startsWith("v") ? resolved : `v${resolved}`;
}

export const Sidebar: React.FC<SidebarProps> = ({
  mobileOpen,
  onNavigate,
  sseConnected,
  serverOnline,
  serverVersion,
  oidcEnabled,
}) => {
  const location = useLocation();
  const navigate = useNavigate();

  const isCurrentActive = (path: string) => {
    if (path === "/dashboard") {
      return location.pathname === "/dashboard" || location.pathname === "/";
    }
    return location.pathname.startsWith(path);
  };

  const openRoute = (path: string) => {
    navigate(path);
    onNavigate();
  };

  return (
    <aside
      className={`fixed bottom-0 left-0 top-18 z-30 flex w-60 shrink-0 select-none flex-col justify-between overflow-y-auto border-r border-border-default bg-canvas pt-4 transition-transform duration-200 md:static md:h-full md:translate-x-0 ${
        mobileOpen ? "translate-x-0 shadow-2xl" : "-translate-x-full"
      }`}
    >
      <div className="flex flex-col">
        <nav className="space-y-1 pr-3" aria-label="Primary navigation">
          {primaryNavItems.map((item) => {
            const Icon = item.icon;
            const isActive = isCurrentActive(item.path);
            return (
              <button
                key={item.path}
                type="button"
                onClick={() => openRoute(item.path)}
                aria-current={isActive ? "page" : undefined}
                className={`group flex w-full items-center gap-3.5 rounded-r-full py-2.5 pl-6 pr-4 text-left text-sm transition-colors duration-150 cursor-pointer ${
                  isActive
                    ? "bg-accent-subtle text-accent font-semibold"
                    : "text-content-secondary hover:bg-surface-hover hover:text-content-primary font-medium"
                }`}
              >
                <Icon
                  className={`h-4.5 w-4.5 shrink-0 transition-colors ${
                    isActive
                      ? "text-accent"
                      : "text-content-muted group-hover:text-content-primary"
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Server Status Footer */}
      <div className="px-4 py-3.5 border-t border-border-subtle space-y-2">
        <div
          title={
            serverOnline === false
              ? "Cannot reach API server"
              : serverOnline
                ? "PrivateMCP API is online"
                : "Checking server status..."
          }
          className="w-full flex items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-left"
        >
          <span className="flex items-center gap-2 text-[11px] font-medium text-content-secondary">
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${
                serverOnline === false
                  ? "bg-danger"
                  : serverOnline
                    ? "bg-success"
                    : "bg-content-subtle"
              }`}
            />
            <span className="truncate">
              {serverOnline === false
                ? "Server Offline"
                : serverOnline
                  ? "Server Online"
                  : "Connecting..."}
            </span>
          </span>
          <span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-[10px] font-mono font-medium text-content-muted">
            {formatVersionBadge(serverVersion)}
          </span>
        </div>

        <div className="rounded-2xl border border-border-subtle bg-surface px-3 py-2 text-[11px] space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-content-muted">SSE Stream</span>
            <span
              className={
                sseConnected
                  ? "text-success font-medium"
                  : "text-warning font-medium"
              }
            >
              {sseConnected ? "Live" : "Reconnecting"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-content-muted">OAuth</span>
            <span className="text-success font-medium">
              {oidcEnabled ? "Active + SSO" : "Active"}
            </span>
          </div>
        </div>
      </div>
    </aside>
  );
};
