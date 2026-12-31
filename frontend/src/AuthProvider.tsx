import { visibleInterval } from "./visibleInterval";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";

import {
  ApiError,
  apiFetch,
  jsonBody,
  readApiError,
  requireOK,
  type ApiRequest,
} from "./api";
import { AuthContext, type Access, type DeviceSelection } from "./auth";

const SESSION_CHANNEL = "router-admin-session";
const SESSION_CHANGED = "session-changed";

async function passwordAccess(
  response: Response,
  sessionStatus = false,
): Promise<Access> {
  const body: unknown = await response.json().catch(() => null);
  if (
    !body ||
    typeof body !== "object" ||
    (sessionStatus &&
      (!("authenticated" in body) || body.authenticated !== true)) ||
    !("must_change_password" in body) ||
    typeof body.must_change_password !== "boolean"
  ) {
    throw new ApiError("unavailable");
  }
  return body.must_change_password ? "must-change" : "signed-in";
}

export default function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState(() => ({
    access: "checking" as Access,
    deviceLinks: new Map<string, DeviceSelection>(),
    scope: new AbortController(),
    key: 0,
  }));
  const current = useRef(session);
  const probe = useRef<AbortController | null>(null);
  const action = useRef<AbortController | null>(null);
  const channel = useRef<BroadcastChannel | null>(null);
  const [busy, setBusy] = useState(false);

  const update = useCallback((access: Access) => {
    if (access === current.current.access) return;
    // A previous session probe must not undo a newer 401 or password challenge.
    probe.current?.abort();
    probe.current = null;
    current.current.scope.abort();
    const next = {
      access,
      deviceLinks: new Map<string, DeviceSelection>(),
      scope: new AbortController(),
      key: current.current.key + 1,
    };
    current.current = next;
    setSession(next);
  }, []);

  const refresh = useCallback(
    async (invalidate = false) => {
      if (invalidate) {
        probe.current?.abort();
        probe.current = null;
        update("checking");
      }
      if (action.current || probe.current) return;
      const controller = new AbortController();
      probe.current = controller;
      try {
        const response = await apiFetch("/api/auth/session", {
          signal: controller.signal,
          retryRead: true,
        });
        const access =
          response.status === 401
            ? "signed-out"
            : await passwordAccess(await requireOK(response), true);
        if (!controller.signal.aborted) update(access);
      } catch {
        if (!controller.signal.aborted) update("unavailable");
      } finally {
        if (probe.current === controller) probe.current = null;
      }
    },
    [update],
  );

  useEffect(() => {
    const recheck = () => {
      if (!document.hidden) void refresh();
    };
    const leave = (event: PageTransitionEvent) => {
      if (!event.persisted) return;
      probe.current?.abort();
      probe.current = null;
      update("checking");
    };
    const resume = (event: PageTransitionEvent) => {
      if (event.persisted) void refresh(true);
    };
    if (typeof BroadcastChannel !== "undefined") {
      channel.current = new BroadcastChannel(SESSION_CHANNEL);
      channel.current.onmessage = ({ data }: MessageEvent<unknown>) => {
        if (data === SESSION_CHANGED) void refresh(true);
      };
    }
    void refresh();
    window.addEventListener("focus", recheck);
    window.addEventListener("pagehide", leave);
    window.addEventListener("pageshow", resume);
    document.addEventListener("visibilitychange", recheck);
    const stop = visibleInterval(recheck, 15_000);
    return () => {
      window.removeEventListener("focus", recheck);
      window.removeEventListener("pagehide", leave);
      window.removeEventListener("pageshow", resume);
      document.removeEventListener("visibilitychange", recheck);
      stop();
      channel.current?.close();
      channel.current = null;
      probe.current?.abort();
      probe.current = null;
      action.current?.abort();
      current.current.scope.abort();
    };
  }, [refresh, update]);

  const runAction = async (send: (signal: AbortSignal) => Promise<Access>) => {
    if (action.current) return;
    const controller = new AbortController();
    action.current = controller;
    probe.current?.abort();
    probe.current = null;
    setBusy(true);
    try {
      const access = await send(controller.signal);
      if (controller.signal.aborted) return;
      update(access);
      channel.current?.postMessage(SESSION_CHANGED);
    } catch (error) {
      if (
        !controller.signal.aborted &&
        error instanceof ApiError &&
        error.code === "unauthorized"
      ) {
        update("signed-out");
      }
      throw error;
    } finally {
      action.current = null;
      if (!controller.signal.aborted) {
        setBusy(false);
        if (current.current.access === "checking") void refresh();
      }
    }
  };

  const sessionRevoked = () => {
    probe.current?.abort();
    update("signed-out");
    channel.current?.postMessage(SESSION_CHANGED);
  };

  const api = useCallback<ApiRequest>(
    async (path, options = {}) => {
      const scope = session.scope.signal;
      const response = await apiFetch(path, {
        ...options,
        signal: options.signal
          ? AbortSignal.any([options.signal, scope])
          : scope,
      });
      if (response.status === 401 && !scope.aborted) {
        update("signed-out");
      }
      if (response.status === 403) {
        const error = await readApiError(response.clone());
        if (!scope.aborted && error.kind === "password-required")
          update("must-change");
      }
      if (scope.aborted) throw new ApiError("aborted");
      return response;
    },
    [session.scope, update],
  );

  return (
    <AuthContext.Provider
      value={{
        access: session.access,
        deviceLinks: session.deviceLinks,
        sessionKey: session.key,
        api,
        busy,
        refresh: () => void refresh(true),
        signIn: (password) =>
          runAction(async (signal) =>
            passwordAccess(
              await requireOK(
                await apiFetch("/api/auth/login", {
                  ...jsonBody({ password }),
                  method: "POST",
                  signal,
                }),
              ),
            ),
          ),
        changePassword: (current, replacement) =>
          runAction(async (signal) => {
            await requireOK(
              await apiFetch("/api/auth/password", {
                ...jsonBody({
                  current_password: current,
                  new_password: replacement,
                }),
                method: "PUT",
                signal,
              }),
            );
            return "signed-out";
          }),
        signOut: () =>
          runAction(async (signal) => {
            await requireOK(
              await apiFetch("/api/auth/session", { method: "DELETE", signal }),
            );
            return "signed-out";
          }),
        sessionRevoked,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}
