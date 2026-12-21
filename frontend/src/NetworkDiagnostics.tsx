import { useEffect, useState, useRef } from "react";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";
import DHCPLeasesPanel from "./DHCPLeasesPanel";
import LANNeighborsPanel from "./LANNeighborsPanel";

type Endpoint = {
  path: string;
  address: string;
  port?: number;
  query?: string;
};
type Result = {
  state: string;
  duration_ms: number;
  device?: string;
  lines: string[] | null;
};
const url = "/api/diagnostics/probe";
const tools: Record<string, string> = {
  ping: "Ping",
  traceroute: "Traceroute",
  route: "Route lookup",
  tcp: "TCP connection",
  dns_a: "DNS A",
  dns_aaaa: "DNS AAAA",
  conntrack: "Connection tracking",
  neighbors: "LAN neighbors",
  leases: "DHCP leases",
};

export default function NetworkDiagnostics() {
  const api = useApi();
  const { t } = useLocale();
  const [targets, setTargets] = useState<Endpoint[]>([]);
  const [operation, select] = useState("ping");
  const [index, setIndex] = useState(0);
  const [count, setCount] = useState(2);
  const current = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [result, setResult] = useState<Result>();
  const passive = ["conntrack", "neighbors", "leases"].includes(operation);
  const options = targets.filter((x) =>
    operation === "tcp"
      ? x.port
      : operation.startsWith("dns_")
        ? x.query
        : true,
  );
  const target = options[index];
  useEffect(() => {
    const c = new AbortController();
    void api(url, { signal: c.signal, retryRead: true })
      .then(requireOK)
      .then(async (r) => {
        const value: Endpoint[] = await r.json();
        if (!c.signal.aborted) setTargets(value);
      })
      .catch(() => {
        if (!c.signal.aborted) setNotice("Unable to load allowed targets.");
      });
    return () => {
      c.abort();
      current.current?.abort();
      current.current = null;
    };
  }, [api]);
  function clear() {
    setResult(undefined);
    setNotice("");
  }
  async function run() {
    if (current.current) return;
    const c = new AbortController();
    current.current = c;
    clear();
    setBusy(true);
    try {
      const r = await api(url, {
        method: "POST",
        signal: c.signal,
        timeoutMs: 12000,
        ...jsonBody({
          operation,
          target: passive ? undefined : target,
          count: operation === "ping" ? count : undefined,
        }),
      });
      if (!r.ok) {
        setNotice(
          [409, 429].includes(r.status)
            ? "Another check is running or the rate limit was reached."
            : "Check the selected target and reload.",
        );
        return;
      }
      const data: Result = await r.json();
      if (!c.signal.aborted) setResult(data);
    } catch {
      setNotice(c.signal.aborted ? "Canceled" : "Diagnostic unavailable");
    } finally {
      current.current = null;
      setBusy(false);
    }
  }
  return (
    <section
      className="probe-panel"
      aria-label={t("Network checks")}
      data-probe-panel=""
    >
      <h2>{t("Network checks")}</h2>
      <p>
        {t(
          "One check at a time. Only approved endpoints are available. Maximum duration is eight seconds.",
        )}
      </p>
      <div className="probe-grid">
        <article>
          <label>
            {t("Operation")}
            <select
              name="probe-operation"
              disabled={busy}
              value={operation}
              onChange={(e) => {
                select(e.target.value);
                setIndex(0);
                clear();
              }}
            >
              {Object.entries(tools).map(([k, v]) => (
                <option key={k} value={k}>
                  {t(v)}
                </option>
              ))}
            </select>
          </label>
          {!passive && (
            <label>
              {t("Path and destination")}
              <select
                name="probe-target"
                disabled={busy || !target}
                value={index}
                onChange={(e) => {
                  setIndex(Number(e.target.value));
                  clear();
                }}
              >
                {options.map((v, i) => (
                  <option key={i} value={i}>
                    {t(v.path)} · {v.address}
                    {operation === "tcp"
                      ? " / " + v.port
                      : operation.startsWith("dns_")
                        ? " / " + v.query
                        : ""}
                  </option>
                ))}
              </select>
            </label>
          )}
          {operation === "ping" && (
            <label>
              {t("Packets")}
              <select
                name="probe-count"
                value={count}
                disabled={busy}
                onChange={(e) => {
                  setCount(Number(e.target.value));
                  clear();
                }}
              >
                {[1, 2, 3, 4].map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </label>
          )}
          {!passive && !target && !notice && (
            <p>
              {t(
                targets.length
                  ? "No matching endpoint in the server allowlist."
                  : "Reading service state…",
              )}
            </p>
          )}
          {operation !== "leases" &&
            operation !== "neighbors" &&
            (busy ? (
              <button
                data-probe-cancel=""
                onClick={() => current.current?.abort()}
              >
                {t("Cancel")}
              </button>
            ) : (
              <button
                data-probe-start=""
                disabled={!passive && !target}
                onClick={() => void run()}
              >
                {t("Run check")}
              </button>
            ))}
        </article>
        <article aria-live="polite">
          {busy && <p>{t("Running…")}</p>}
          {notice && <p role="status">{t(notice)}</p>}
          {result && (
            <div data-probe-state={result.state}>
              <strong>{t(result.state)}</strong>
              <p>
                {result.device} · {result.duration_ms} ms
              </p>
              {result.lines?.map((line, i) => (
                <p key={i}>{line}</p>
              ))}
            </div>
          )}
          {!result && !busy && !notice && (
            <p>{t("Results are shown for the current selection only.")}</p>
          )}
        </article>
      </div>
      {operation === "leases" && <DHCPLeasesPanel />}
      {operation === "neighbors" && <LANNeighborsPanel />}
    </section>
  );
}
