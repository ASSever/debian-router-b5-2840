import { useState, useRef, useCallback, useEffect } from "react";
import { useApi } from "./auth";
import { visibleInterval } from "./visibleInterval";
import {
  verified,
  reflects,
  type View,
  type Snapshot,
  type Intent,
} from "./igdPolicy";

const endpoint = "/api/network/firewall/igd";
const unconfirmed = "Change not confirmed. Check the current permissions.";
export default function useIGD() {
  const api = useApi();
  const [data, setData] = useState<Snapshot>();
  const [error, setError] = useState(false);
  const [tick, setTick] = useState(0);
  const [suspended, setSuspended] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const flight = useRef<AbortController | null>(null);
  const writing = useRef(false);
  const refresh = useCallback(
    async (change?: Intent) => {
      if (document.hidden || writing.current || (!change && flight.current))
        return;
      flight.current?.abort();
      const controller = new AbortController();
      flight.current = controller;
      const { signal } = controller;
      if (change) writing.current = true;
      try {
        let accepted = false;
        if (change) {
          const { action, revision, device, id } = change;
          // Even when the browser loses the reply the owner may have
          // committed the operation. Read back once, never replay the POST.
          const saved = await api(endpoint, {
            signal,
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              action,
              revision,
              device,
              id,
              confirm: true,
            }),
            timeoutMs: 6000,
          }).catch(() => null);
          if (signal.aborted) return;
          accepted = saved?.status === 200;
          setMessage(
            accepted
              ? "Change accepted. Checking the firewall…"
              : saved?.status === 409
                ? "This record changed. Review the current list."
                : unconfirmed,
          );
          await saved?.body?.cancel().catch(() => {});
        }
        // Count the read latency against the remaining lifetime.
        const received = performance.now();
        const response = await api(endpoint, { signal, timeoutMs: 6000 });
        if (!response.ok) throw Error();
        const current: View = await response.json();
        if (!verified(current)) throw Error();
        if (signal.aborted) return;
        setTick(performance.now());
        setData({ ...current, received });
        setSuspended(document.hidden);
        setError(false);
        if (change && accepted)
          setMessage(
            reflects(current, change)
              ? "Firewall status refreshed."
              : unconfirmed,
          );
      } catch {
        if (!signal.aborted) {
          setError(true);
          setSuspended(false);
          setMessage(
            change
              ? "Change not confirmed. Check the current permissions."
              : "",
          );
        }
      } finally {
        if (flight.current === controller) {
          flight.current = null;
          writing.current = false;
          setBusy(false);
        }
      }
    },
    [api],
  );
  useEffect(() => {
    const visible = () => {
      if (document.hidden) {
        setSuspended(true);
        if (!writing.current) {
          flight.current?.abort();
          flight.current = null;
        }
      } else void refresh();
    };
    const initial = window.setTimeout(visible, 0);
    document.addEventListener("visibilitychange", visible);
    return () => {
      window.clearTimeout(initial);
      document.removeEventListener("visibilitychange", visible);
      flight.current?.abort();
      flight.current = null;
      writing.current = false;
    };
  }, [refresh]);
  const observed = data?.state;
  useEffect(() => {
    if (!observed || observed === "offline") return;
    return visibleInterval(
      () => void refresh(),
      observed === "active" ? 3000 : 6000,
    );
  }, [observed, refresh]);

  const counting = !!data?.grants?.length && !error && !suspended;
  useEffect(() => {
    if (!counting || !data?.grants?.length) return;
    const deadline =
      Math.min(...data.grants.map((g) => Date.parse(g.Expires))) -
      Date.parse(data.now) +
      data.received;
    const remaining = deadline - performance.now();
    const update = visibleInterval(() => setTick(performance.now()), 1000);
    // Closed locally at zero. Only the next verified snapshot may show
    // removal or a successor. Leave failed reads to the normal poll.
    const expiry =
      remaining > 0
        ? window.setTimeout(() => {
            if (document.hidden) return;
            setTick(performance.now());
            void refresh();
          }, Math.ceil(remaining))
        : undefined;
    return () => {
      update();
      window.clearTimeout(expiry);
    };
  }, [counting, data, refresh]);
  function apply(change: Intent) {
    if (writing.current) return;
    setBusy(true);
    setMessage("");
    void refresh(change);
  }
  return { data, error, suspended, tick, busy, message, refresh, apply };
}
