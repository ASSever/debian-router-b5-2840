import { useState, useEffect, useRef } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  endpoint,
  reasons,
  protocolNames,
  type Report,
  type Batch,
  type CheckResult,
} from "./proxyCatalog";

export type Probes = {
  busy: boolean;
  stale: boolean;
  status: Record<number, string>;
};
type Props = {
  report: Report;
  locked: boolean;
  canRemove: boolean;
  remove: (source: string, server: number) => void;
  onProbes: (probes: Probes) => void;
};
const url = endpoint + "/batch";
const rank = (r: Batch["results"][number]) =>
  r.status === "passed" ? r.elapsed_ms : Infinity;
function validResult(r: Batch["results"][number], pending: boolean) {
  return (
    Number.isSafeInteger(r?.line) &&
    r.line > 0 &&
    (["passed", "failed"].includes(r.status) ||
      (pending && ["checking", "queued"].includes(r.status))) &&
    Number.isSafeInteger(r.elapsed_ms) &&
    r.elapsed_ms >= 0
  );
}
function snapshot(data: Batch): Batch | null {
  if (data.generation === "") return null;
  if (
    !data.generation ||
    typeof data.revision !== "string" ||
    typeof data.running !== "boolean" ||
    !Array.isArray(data.results) ||
    data.results.length > 32 ||
    !data.results.every((r) => validResult(r, data.running)) ||
    new Set(data.results.map((r) => r.line)).size !== data.results.length
  )
    throw Error();
  return data;
}

export default function ProxyServers({
  report,
  locked,
  canRemove,
  remove,
  onProbes,
}: Props) {
  const api = useApi(),
    { t, number, measure, language } = useLocale();
  const [chosen, setChosen] = useState<number[]>([]);
  const [batch, setBatch] = useState<Batch | null>(null);
  const [sending, setSending] = useState(false);
  const [reload, setReload] = useState(0);
  const [checking, setChecking] = useState<number | null>(null);
  const [checks, setChecks] = useState<Record<number, CheckResult | string>>(
    {},
  );
  const [error, setError] = useState("");
  const [readFailed, setReadFailed] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [filter, setFilter] = useState("");
  const [protocol, setProtocol] = useState("");
  const pending = useRef<AbortController | null>(null);
  const batchEnabled = !!report.id && report.rows.some((r) => r.server_id);
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    if (!batchEnabled || sending) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const refresh = async () => {
      if (document.hidden) return;
      try {
        const response = await api(url, { signal: controller.signal });
        if (!response.ok) throw Error();
        const data = snapshot(await response.json());
        if (controller.signal.aborted) return;
        setReadFailed(false);
        setBatch(data);
        if (data?.running && !document.hidden)
          timer = setTimeout(refresh, 1000);
      } catch {
        if (!controller.signal.aborted) setReadFailed(true);
      }
    };
    function visibility() {
      clearTimeout(timer);
      if (!document.hidden && !controller.signal.aborted)
        setReload((x) => x + 1);
    }
    document.addEventListener("visibilitychange", visibility);
    void refresh();
    return () => {
      controller.abort();
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [api, sending, batchEnabled, reload]);

  // A previous run can be stale even after reloading the correct catalog.
  const mismatched = !!batch && batch.revision !== report.id;
  const stale =
    conflict || (!!batch && (mismatched ? !batch.stale : !!batch.stale));
  const busy = sending || checking !== null || !!batch?.running;
  const visible = !readFailed && !stale && !mismatched ? batch : null;
  useEffect(() => {
    onProbes({
      busy,
      stale,
      status: Object.fromEntries(
        (visible?.results ?? []).map((r) => [r.line, r.status]),
      ),
    });
  }, [onProbes, busy, stale, visible]);
  async function probe(id?: number) {
    const cancel = id == null && batch?.running;
    if (pending.current || (!cancel && (locked || busy || stale))) return;
    const request = new AbortController();
    pending.current = request;
    setError("");
    if (id) setChecking(id);
    else setSending(true);
    try {
      const response = await api(id ? endpoint + "/check" : url, {
        signal: request.signal,
        method: "POST",
        timeoutMs: 20000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          id
            ? { line: id, subscription_id: report.id }
            : cancel
              ? { cancel: batch.generation }
              : { revision: report.id, servers: chosen },
        ),
      });
      const data = await response.json();
      if (request.signal.aborted) return;
      if (!response.ok) {
        if (data.error === "subscription_changed") setConflict(true);
        const message = reasons[data.error] ?? "Unable to check this server.";
        if (id) setChecks((prev) => ({ ...prev, [id]: message }));
        else setError(message);
      } else if (id) {
        if (
          !validResult({ ...data, line: data.line ?? id }, false) ||
          (data.line != null && data.line !== id)
        )
          throw Error();
        setChecks((prev) => ({ ...prev, [id]: data }));
      } else setBatch(snapshot(data));
    } catch {
      if (request.signal.aborted) return;
      const message = "Unable to check this server.";
      if (id) setChecks((prev) => ({ ...prev, [id]: message }));
      else setError(message);
    } finally {
      pending.current = null;
      if (!request.signal.aborted) {
        setSending(false);
        setChecking(null);
      }
    }
  }
  function describe(r: {
    status: string;
    reason?: string;
    elapsed_ms: number;
  }) {
    if (r.status === "passed")
      return t("HTTPS check passed in {elapsed}.", {
        elapsed: measure(r.elapsed_ms, "ms"),
      });
    if (r.status === "failed")
      return t(reasons[r.reason ?? ""] ?? "The HTTPS check failed.");
    return t(r.status === "queued" ? "Queued" : "Checking…");
  }
  const items = report.rows.map((row) => {
    const src = report.sources?.find((s) => s.id === row.source_id);
    const name = src ? src.name + " · " + src.id.slice(0, 8) : "";
    const proto = protocolNames[row.protocol ?? ""] ?? "";
    return {
      row,
      id: row.server_id ?? row.line,
      name,
      proto,
      label: [name, "#" + row.line, proto].filter(Boolean).join(" · "),
    };
  });
  const found = items.filter(
    ({ row, label }) =>
      (!protocol || row.protocol === protocol) &&
      label.toLowerCase().includes(filter.trim().toLowerCase()),
  );
  return (
    <section className="proxy-servers" aria-labelledby="proxy-list-title">
      <h4 id="proxy-list-title">{t("Servers and HTTPS checks")}</h4>
      <p role="status">
        {t("{imported} imported · {rejected} rejected", {
          imported: number(report.imported),
          rejected: number(report.rejected),
        })}
      </p>
      <div className="proxy-tools">
        <label className="static-wan-field">
          {t("Filter by source or line")}
          <input
            type="search"
            autoComplete="off"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </label>
        <label className="static-wan-field">
          {t("Protocol")}
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value)}
          >
            <option value="">{t("All protocols")}</option>
            {Object.entries(protocolNames).map(([v, n]) => (
              <option key={v} value={v}>
                {n}
              </option>
            ))}
          </select>
        </label>
      </div>
      {batchEnabled && (
        <div className="proxy-batch">
          <h5>{t("Batch HTTPS checks")}</h5>
          <p>{t("Select up to 32 servers. Two checks run at a time.")}</p>
          <div className="static-wan-actions">
            <button
              className="refresh-button"
              type="button"
              disabled={
                sending ||
                (!batch?.running &&
                  (locked ||
                    !chosen.length ||
                    checking !== null ||
                    stale ||
                    readFailed))
              }
              onClick={() => void probe()}
            >
              {t(batch?.running ? "Cancel checks" : "Check selected servers")}
            </button>
            <span>
              {t("Selected for testing")} · {number(chosen.length)}/32
            </span>
            <button
              type="button"
              className="refresh-button"
              disabled={busy || !chosen.length}
              onClick={() => setChosen([])}
            >
              {t("Clear selection")}
            </button>
          </div>
          {readFailed && (
            <p role="alert">
              {t("Unable to read check results.")}{" "}
              <button
                type="button"
                className="refresh-button"
                onClick={() => setReload((x) => x + 1)}
              >
                {t("Retry")}
              </button>
            </p>
          )}
          {error && !stale && <p role="alert">{t(error)}</p>}
          {visible && (
            <>
              <p>
                {visible.target === "https://www.gstatic.com/generate_204"
                  ? "www.gstatic.com · "
                  : ""}
                {t("Completed checks")} ·{" "}
                {
                  visible.results.filter(
                    (r) => r.status === "passed" || r.status === "failed",
                  ).length
                }
                /{visible.results.length}
              </p>
              <ol aria-live="polite">
                {[...visible.results]
                  .sort((a, b) => rank(a) - rank(b))
                  .map((r) => (
                    <li key={r.line}>
                      <bdi>
                        {
                          items.find((s) => !s.row.error && s.id === r.line)
                            ?.label
                        }
                      </bdi>{" "}
                      · {describe(r)}
                      {r.checked_at
                        ? " · " +
                          new Date(r.checked_at * 1000).toLocaleString(language)
                        : ""}
                    </li>
                  ))}
              </ol>
            </>
          )}
        </div>
      )}
      {stale && (
        <p role="alert">
          {t("The saved subscription changed. Reload before checking.")}
        </p>
      )}
      {!found.length && <p role="status">{t("No matching servers.")}</p>}
      <ul className="proxy-rows" aria-label={t("Subscription import results")}>
        {found.map(({ row, id, label }) => {
          const result = checks[id];
          const inBatch = visible?.results.find((r) => r.line === id);
          return (
            <li key={(row.source_id ?? "") + ":" + row.line}>
              <div>
                {row.server_id && !row.error ? (
                  <label>
                    <input
                      type="checkbox"
                      checked={chosen.includes(id)}
                      disabled={
                        locked ||
                        busy ||
                        stale ||
                        (!chosen.includes(id) && chosen.length >= 32)
                      }
                      onChange={(e) =>
                        setChosen(
                          e.target.checked
                            ? [...chosen, id]
                            : chosen.filter((x) => x !== id),
                        )
                      }
                    />
                    <bdi>{label}</bdi>
                  </label>
                ) : (
                  <bdi>{label}</bdi>
                )}
                {row.error ? (
                  <p>{t(reasons[row.error] ?? "Invalid entry.")}</p>
                ) : (
                  <p aria-live="polite">
                    {checking === id
                      ? t("Checking…")
                      : stale || !result
                        ? inBatch
                          ? t("Batch HTTPS checks") + " · " + describe(inBatch)
                          : t("Connectivity unchecked.")
                        : typeof result === "string"
                          ? t(result)
                          : describe(result)}
                  </p>
                )}
                {row.warning && (
                  <small>
                    {t(reasons[row.warning] ?? "Review this entry before use.")}
                  </small>
                )}
              </div>
              {!row.error && (
                <div className="static-wan-actions">
                  <button
                    className="refresh-button"
                    type="button"
                    aria-label={
                      t("Check server on line {line}", {
                        line: number(row.line),
                      }) + (row.source_id ? " · " + label : "")
                    }
                    disabled={locked || busy || stale}
                    onClick={() => void probe(id)}
                  >
                    {t("Check server")}
                  </button>
                  {row.source_id && row.server_id && (
                    <button
                      className="refresh-button"
                      type="button"
                      disabled={locked || !canRemove || busy || stale}
                      onClick={() => remove(row.source_id!, id)}
                    >
                      {t("Remove server")}
                    </button>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
