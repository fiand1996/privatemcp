import { useSearchParams } from "react-router-dom";
import { Key, KeyRound, ShieldCheck } from "lucide-react";
import { ApiKeysView } from "../api-keys/ApiKeysView";
import { ClientsView } from "../oauth/ClientsView";

type AccessTab = "api-keys" | "oauth";

export function AccessView() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab: AccessTab =
    searchParams.get("tab") === "oauth" ? "oauth" : "api-keys";

  const switchTab = (tab: AccessTab) => {
    setSearchParams({ tab }, { replace: true });
  };

  const tabs = [
    { id: "api-keys" as const, label: "API Keys", icon: Key },
    { id: "oauth" as const, label: "OAuth", icon: ShieldCheck },
  ];

  return (
    <div className="flex flex-col min-h-full bg-canvas">
      {/* Tabbed Section Header */}
      <div className="border-b border-border-default bg-surface/50 backdrop-blur-md px-4 sm:px-6 lg:px-8 pt-6 pb-0 shrink-0">
        <div className="max-w-6xl mx-auto">
          <div className="flex items-center gap-3 mb-2">
            <div className="h-9 w-9 rounded-xl bg-accent-subtle text-accent flex items-center justify-center">
              <KeyRound className="h-4.5 w-4.5" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-content-primary">
                Access Control
              </h1>
              <p className="text-xs text-content-muted">
                Scoped API keys for local IDEs &amp; scripts and OAuth sessions
                for web &amp; remote MCP clients
              </p>
            </div>
          </div>

          <div
            role="tablist"
            aria-label="Access credentials type"
            className="flex items-center gap-1 overflow-x-auto mt-4"
          >
            {tabs.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => switchTab(tab.id)}
                  className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-t-lg border-b-2 transition-all cursor-pointer whitespace-nowrap ${
                    isActive
                      ? "border-accent text-accent bg-accent-subtle/30"
                      : "border-transparent text-content-secondary hover:text-content-primary hover:bg-surface-hover/60"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Tab Content */}
      <div className="flex-1">
        {activeTab === "api-keys" ? <ApiKeysView /> : <ClientsView />}
      </div>
    </div>
  );
}
