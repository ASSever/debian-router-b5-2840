import { useEffect, useState, useRef } from "react";
import { CheckReturn, ReceivedAt } from "./ConnectionChecks";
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

const reasons: Record<string, string> = {
  dns_failed:
    "The selected resolver did not return a usable DNS answer. Verify the name and record type.",
  transport_failed:
    "The TCP connection to this address and port failed. Check the service and its path.",
  icmp_failed: "The target did not answer ICMP. It may filter these packets.",
  timeout: "The check expired before the result could be confirmed.",
  unavailable:
    "This check could not run. Verify the selected path and tool on the router.",
};
function validEndpoint(row: Endpoint) {
  return (
    row &&
    ["wan", "lan", "local", "management", "pppoe", "wan-vlan"].includes(
      row.path,
    ) &&
    typeof row.address === "string" &&
    !!row.address &&
    (row.port === undefined ||
      (Number.isInteger(row.port) && row.port > 0 && row.port <= 65535)) &&
    (row.query === undefined || typeof row.query === "string")
  );
}
export default function NetworkDiagnostics() {
  const api = useApi();
  const { t } = useLocale();
  const [targets, setTargets] = useState<Endpoint[] | null>();
  const [revision, retry] = useState(0);
  const [operation, select] = useState("ping");
  const [index, setIndex] = useState(0);
  const [count, setCount] = useState(2);
  const current = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [result, setResult] = useState<Result & { received: Date }>();
  const passive = ["conntrack", "neighbors", "leases"].includes(operation);
  const options = (targets ?? []).filter((x) =>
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
        if (
          !Array.isArray(value) ||
          value.length > 18 ||
          !value.every(validEndpoint)
        )
          throw new Error();
        if (!c.signal.aborted) setTargets(value);
      })
      .catch(() => {
        if (!c.signal.aborted) setTargets(null);
      });
    return () => {
      c.abort();
      current.current?.abort();
      current.current = null;
    };
  }, [api, revision]);
  function clear() {
    setResult(undefined);
    setNotice("");
  }
  async function run() {
    if (current.current || (!passive && !target)) return;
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
      if (current.current !== c) return;
      if (!r.ok) {
        setNotice(
          [409, 429].includes(r.status)
            ? "Another check is running or the rate limit was reached."
            : "Check the selected target and reload.",
        );
        return;
      }
      const data: Result = await r.json();
      if (
        !data ||
        ![
          "ok",
          "transport_failed",
          "dns_failed",
          "timeout",
          "incomplete",
          "icmp_failed",
          "partial",
          "unavailable",
          "invalid",
          "canceled",
        ].includes(data.state) ||
        !Number.isSafeInteger(data.duration_ms) ||
        data.duration_ms < 0 ||
        (data.device !== undefined && typeof data.device !== "string") ||
        (data.lines !== null &&
          (!Array.isArray(data.lines) ||
            !data.lines.every((row) => typeof row === "string")))
      )
        throw new Error();
      if (!c.signal.aborted && current.current === c)
        setResult({ ...data, received: new Date() });
    } catch {
      if (current.current === c)
        setNotice(c.signal.aborted ? "Canceled" : "Diagnostic unavailable");
    } finally {
      if (current.current === c) {
        current.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <section
      className="probe-panel check-view"
      id="probe-tools"
      tabIndex={-1}
      aria-label={t("Network checks")}
      data-probe-panel=""
    >
      <h2>{t("Network checks")}</h2>
      <p className="check-hint">
        {t(
          "Checks run on the router using the selected path. They do not measure traffic forwarded from a client.",
        )}
      </p>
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
          {!passive && !target && (
            <p role={targets === null ? "alert" : "status"}>
              {t(
                targets === null
                  ? "Unable to load allowed targets."
                  : targets === undefined
                    ? "Reading service state…"
                    : "No matching endpoint in the server allowlist.",
              )}
            </p>
          )}
          <div className="probe-actions">
            {!passive && (
              <button
                type="button"
                disabled={busy || targets === undefined}
                onClick={() => {
                  clear();
                  setIndex(0);
                  setTargets(undefined);
                  retry((n) => n + 1);
                }}
              >
                {t("Refresh targets")}
              </button>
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
          </div>
        </article>
        <article aria-live="polite">
          {busy && <p>{t("Running…")}</p>}
          {notice && <p role="status">{t(notice)}</p>}
          {result && (
            <div
              className="probe-result"
              data-probe-state={result.state}
              data-outcome={
                result.state === "ok"
                  ? "ok"
                  : Object.hasOwn(reasons, result.state)
                    ? "failed"
                    : "unknown"
              }
            >
              <strong>
                {t(tools[operation])} · {t(result.state)}
              </strong>
              <p>
                {target && !passive && (
                  <code>
                    {target.address}
                    {operation === "tcp"
                      ? " / " + target.port
                      : operation.startsWith("dns_")
                        ? " / " + target.query
                        : ""}{" "}
                    ·{" "}
                  </code>
                )}
                {result.device && <code>{result.device} · </code>}
                {result.duration_ms} ms
              </p>
              <ReceivedAt time={result.received} />
              {Object.hasOwn(reasons, result.state) && (
                <p>{t(reasons[result.state])}</p>
              )}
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
      <CheckReturn />
    </section>
  );
}
