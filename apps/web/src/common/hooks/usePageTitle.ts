import { useEffect } from "react";
import { useLocation } from "react-router-dom";

const ROUTE_TITLES: Record<string, string> = {
  "/login": "Sign In — PrivateMCP",
  "/oauth/consent": "Authorize Client — PrivateMCP",
  "/dashboard": "Dashboard — PrivateMCP",
  "/providers": "Providers — PrivateMCP",
  "/providers/server-ops": "Server Ops — Providers — PrivateMCP",
  "/endpoints": "Endpoints — PrivateMCP",
  "/tools": "Tools — PrivateMCP",
  "/access": "Access — PrivateMCP",
  "/audit": "Audit Logs — PrivateMCP",
};

export function PageTitleSync() {
  const { pathname } = useLocation();

  useEffect(() => {
    if (ROUTE_TITLES[pathname]) {
      document.title = ROUTE_TITLES[pathname]!;
    } else if (pathname.startsWith("/providers/")) {
      document.title = "Provider Configuration — PrivateMCP";
    } else {
      document.title = "PrivateMCP";
    }
  }, [pathname]);

  return null;
}
