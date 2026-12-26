import React, { Suspense, lazy } from "react";
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { AppearanceProvider } from "./common/context/AppearanceContext";
import { ToastProvider } from "./common/context/ToastContext";
import { AppLayout } from "./common/components/layout/AppLayout";
import { PageTitleSync } from "./common/hooks/usePageTitle";

function lazyView<T extends Record<string, React.ComponentType>>(
  loader: () => Promise<T>,
  exportName: keyof T,
) {
  return lazy(async () => {
    const mod = await loader();
    return { default: mod[exportName] as React.ComponentType };
  });
}

const LoginView = lazyView(
  () => import("./features/auth/LoginView"),
  "LoginView",
);
const ConsentView = lazyView(
  () => import("./features/oauth/ConsentView"),
  "ConsentView",
);
const DashboardView = lazyView(
  () => import("./features/dashboard/DashboardView"),
  "DashboardView",
);
const ProvidersView = lazyView(
  () => import("./features/providers/ProvidersView"),
  "ProvidersView",
);
const ProviderDetailView = lazyView(
  () => import("./features/providers/ProviderDetailView"),
  "ProviderDetailView",
);
const EndpointsView = lazyView(
  () => import("./features/endpoints/EndpointsView"),
  "EndpointsView",
);
const ServersView = lazyView(
  () => import("./features/servers/ServersView"),
  "ServersView",
);
const ToolsView = lazyView(
  () => import("./features/tools/ToolsView"),
  "ToolsView",
);
const AccessView = lazyView(
  () => import("./features/access/AccessView"),
  "AccessView",
);
const AuditLogsView = lazyView(
  () => import("./features/audit/AuditLogsView"),
  "AuditLogsView",
);

const RouteFallback: React.FC = () => (
  <div className="flex h-screen items-center justify-center bg-canvas">
    <div className="h-8 w-8 rounded-full border-2 border-accent border-t-transparent animate-spin" />
  </div>
);

function RequireAuth({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) return <RouteFallback />;
  if (!user) {
    const returnTo = `${location.pathname}${location.search}`;
    return (
      <Navigate
        to={`/login?returnTo=${encodeURIComponent(returnTo)}`}
        replace
      />
    );
  }
  return <>{children}</>;
}

export const App: React.FC = () => {
  return (
    <AppearanceProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <PageTitleSync />
            <Suspense fallback={<RouteFallback />}>
              <Routes>
                <Route path="/login" element={<LoginView />} />
                <Route
                  path="/oauth/consent"
                  element={
                    <RequireAuth>
                      <ConsentView />
                    </RequireAuth>
                  }
                />
                <Route
                  element={
                    <RequireAuth>
                      <AppLayout />
                    </RequireAuth>
                  }
                >
                  <Route
                    path="/"
                    element={<Navigate to="/dashboard" replace />}
                  />
                  <Route path="/dashboard" element={<DashboardView />} />
                  <Route path="/providers" element={<ProvidersView />} />
                  <Route
                    path="/providers/server-ops"
                    element={<ServersView />}
                  />
                  <Route
                    path="/providers/:id"
                    element={<ProviderDetailView />}
                  />
                  <Route path="/endpoints" element={<EndpointsView />} />
                  <Route
                    path="/servers"
                    element={<Navigate to="/providers/server-ops" replace />}
                  />
                  <Route path="/tools" element={<ToolsView />} />
                  <Route path="/access" element={<AccessView />} />
                  <Route
                    path="/api-keys"
                    element={<Navigate to="/access?tab=api-keys" replace />}
                  />
                  <Route
                    path="/oauth-clients"
                    element={<Navigate to="/access?tab=oauth" replace />}
                  />
                  <Route path="/audit" element={<AuditLogsView />} />
                  <Route
                    path="*"
                    element={<Navigate to="/dashboard" replace />}
                  />
                </Route>
              </Routes>
            </Suspense>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </AppearanceProvider>
  );
};
