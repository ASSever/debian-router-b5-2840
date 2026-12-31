import { useCallback, useLayoutEffect, useRef, type ReactNode } from "react";
import { AuthContext, useAuth } from "./auth";
import { ApiError, type ApiRequest } from "./api";
import { waitForTab } from "./waitForTab";

// Key this boundary by the committed route, below session and transaction
// providers. A cancelled navigation must leave the current readers intact.
export default function RouteRequests({ children }: { children: ReactNode }) {
  const auth = useAuth();
  const send = auth.api;
  const scope = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    const controller = new AbortController();
    scope.current = controller;
    return () => controller.abort();
  }, []);

  const api = useCallback<ApiRequest>(
    async (path, options = {}) => {
      const method = options.method?.toUpperCase() ?? "GET";
      // Leaving a screen cannot undo an operation on the server.
      if (method !== "GET" && method !== "HEAD") return send(path, options);
      const route = scope.current?.signal;
      if (!route || route.aborted) throw new ApiError("aborted");
      const signal = options.signal
        ? AbortSignal.any([route, options.signal])
        : route;
      if (document.hidden) await waitForTab(signal);
      return send(path, { ...options, signal });
    },
    [send],
  );
  return (
    <AuthContext.Provider value={{ ...auth, api }}>
      {children}
    </AuthContext.Provider>
  );
}
