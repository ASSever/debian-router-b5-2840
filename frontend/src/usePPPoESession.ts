import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { visibleInterval } from "./visibleInterval";
import { requireOK } from "./api";

export const sessionPath = "/api/network/wan/pppoe";

export const sessionLabels = {
  disconnected: "Disconnected",
  connecting: "Connecting…",
  connected: "Connected",
  auth_failed: "Authentication failed. Check the PPPoE login and password.",
  no_peer: "No PPPoE server answered on the WAN cable.",
  reconnecting: "Reconnecting…",
};

type Session = {
  state: keyof typeof sessionLabels;
  interface: string;
  configured: boolean;
  address?: string;
  peer_address?: string;
  mtu?: number;
  mru?: number;
};

function session(value: Session): Session {
  if (
    typeof value?.state !== "string" ||
    !Object.hasOwn(sessionLabels, value.state) ||
    typeof value.configured !== "boolean" ||
    (!value.configured && value.state !== "disconnected") ||
    typeof value.interface !== "string" ||
    !value.interface ||
    (value.state === "connected" && !value.address) ||
    (value.address !== undefined && typeof value.address !== "string") ||
    (value.peer_address !== undefined &&
      typeof value.peer_address !== "string") ||
    [value.mtu, value.mru].some(
      (n) => n !== undefined && (!Number.isInteger(n) || n < 1280 || n > 1492),
    )
  )
    throw new Error("Invalid PPPoE session");
  const {
    interface: device,
    state,
    configured,
    address,
    peer_address,
    mtu,
    mru,
  } = value;
  return {
    interface: device,
    state,
    configured,
    address,
    peer_address,
    mtu,
    mru,
  };
}

export function usePPPoESession(revision: number | undefined, busy: boolean) {
  const api = useApi();
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<{
    attempt: number;
    revision: number;
    data: Session | null;
  }>();
  useEffect(() => {
    if (busy || revision === undefined) return;
    const generation = revision;
    let pending: AbortController | undefined;
    async function read() {
      if (document.hidden || pending) return;
      const request = new AbortController();
      pending = request;
      try {
        const response = await requireOK(
          await api(sessionPath, { signal: request.signal, timeoutMs: 6000 }),
        );
        const data = session(await response.json());
        if (!request.signal.aborted)
          setResult({ revision: generation, attempt, data });
      } catch {
        if (!request.signal.aborted)
          setResult({ revision: generation, attempt, data: null });
      } finally {
        if (pending === request) pending = undefined;
      }
    }
    function visibility() {
      if (document.hidden) {
        pending?.abort();
        pending = undefined;
      } else setAttempt((n) => n + 1);
    }
    void read();
    const stop = visibleInterval(() => void read(), 3000);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      stop();
      pending?.abort();
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [api, revision, attempt, busy]);
  return {
    status:
      result?.revision === revision && result?.attempt === attempt
        ? result.data
        : undefined,
    refresh: () => setAttempt((n) => n + 1),
  };
}
