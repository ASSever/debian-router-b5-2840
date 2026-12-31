import { different, useDraftBaseline } from "./drafts";
import { useEffect, useRef, useState } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type Target = {
  name: string;
  kind: string;
  address: string;
  path: string;
  query?: string;
  tls_name?: string;
};
type Config = {
  interval_seconds: number;
  timeout_seconds: number;
  dns_server: string;
  targets: Target[];
};
type Incident = {
  id: string;
  kind: string;
  target: string;
  path: string;
  to?: string;
  at: string;
  reason: string;
};
type Sample = {
  revision?: string;
  target: string;
  checked_at: string;
  result: string;
  family?: number;
  timed_out: boolean;
};
type Report = {
  config: Config;
  revision: string;
  editable: boolean;
  stale: boolean;
  incomplete: boolean;
  history: Sample[];
  events: Incident[];
  quality: Record<
    string,
    {
      attempts: number;
      timeouts: number;
      loss_percent: number;
      latency_ms: number | null;
      jitter_ms: number | null;
      next: string;
    }
  >;
};
const results: Record<string, string> = {
  ok: "Available",
  dns_failed: "DNS failure",
  transport_failed: "Connection failed",
  icmp_failed: "Echo failed",
  tls_failed: "TLS verification failed",
  http_failed: "HTTP failure",
  path_denied: "Path denied",
  path_unavailable: "Path unavailable",
  failed_over: "Backup activated",
  preferred_recovered: "Preferred path restored",
  no_confirmed_path: "No confirmed path",
  confirmed: "Path confirmed",
  outage: "Outage",
  recovered: "Recovered",
  switch: "Path change",
};
const paths = ["wan", "wan-vlan", "pppoe", "lan", "local"];
function exportEvents(events: Incident[]) {
  const link = document.createElement("a");
  const rows = events.map(({ id, at, kind, path, to, reason }) => ({
    id,
    at,
    kind,
    path,
    to,
    reason,
  }));
  const href = URL.createObjectURL(
    new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" }),
  );
  link.href = href;
  link.download = "monitor-events.json";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

const conflict = "Configuration changed. Cancel and reopen the editor.";
const uncertain =
  "Save not confirmed. Check the current targets before editing again.";

export default function MonitorPanel() {
  const api = useApi();
  const { t, language, number, measure } = useLocale();
  const [data, setData] = useState<Report>();
  const [draft, setDraft] = useState<{ revision: string; config: Config }>();
  const [busy, setBusy] = useState(false);
  const [offline, setOffline] = useState(false);
  const [notice, setNotice] = useState("");
  const [filter, setFilter] = useState("");
  const [search, setSearch] = useState("");
  const writing = useRef(false);
  const editor = useRef<HTMLLegendElement>(null);
  const resultMessage = useRef<HTMLParagraphElement>(null);
  const editing = !!draft;
  useEffect(() => {
    if (editing) editor.current?.focus();
    else resultMessage.current?.focus();
  }, [editing]);
  const poll = useRef<AbortController | null>(null);
  const [refresh, setRefresh] = useState(0);
  const verification = useRef<
    { acknowledged: boolean; config: Config; revision: string } | undefined
  >(undefined);
  const blocked =
    notice === conflict ||
    notice === uncertain ||
    (!!draft && (draft.revision !== data?.revision || !data?.editable));
  useDraftBaseline(!!draft, draft?.config);
  useEffect(() => {
    const controller = new AbortController();
    poll.current = controller;
    let timer: number;

    async function read() {
      if (controller.signal.aborted) return;
      try {
        const response = await requireOK(
          await api("/api/monitor", {
            signal: controller.signal,
            timeoutMs: 8000,
          }),
        );
        const value: Report = await response.json();
        if (
          !Array.isArray(value.config?.targets) ||
          !Array.isArray(value.events) ||
          !Array.isArray(value.history) ||
          !value.quality ||
          !/^[0-9a-f]{64}$/.test(value.revision)
        )
          throw new Error();
        if (controller.signal.aborted) return;
        setData(value);
        setOffline(false);
        const pending = verification.current;
        if (pending) {
          if (!pending.acknowledged) setNotice(uncertain);
          else if (
            value.revision === pending.revision ||
            different(value.config, pending.config)
          )
            setNotice(conflict);
          else {
            setDraft(undefined);
            setNotice("Monitor settings saved.");
          }
        }
      } catch {
        if (controller.signal.aborted) return;
        setOffline(true);
        if (verification.current) setNotice(uncertain);
      }
      if (verification.current) {
        writing.current = false;
        verification.current = undefined;
        setBusy(false);
      }
      timer = window.setTimeout(read, 5000);
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, refresh]);
  async function apply() {
    if (
      !draft ||
      offline ||
      blocked ||
      writing.current ||
      !different(data?.config, draft.config)
    )
      return;
    writing.current = true;
    poll.current?.abort();
    setBusy(true);
    setNotice("Saving monitor settings…");
    let acknowledged = false;
    try {
      const response = await requireOK(
        await api("/api/monitor", { method: "PUT", ...jsonBody(draft) }),
      );
      acknowledged = !different(await response.json(), draft.config);
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.status === 400 || err.status === 409)
      ) {
        setNotice(
          err.status === 409
            ? conflict
            : "Check target names, destinations, paths and allowed ports.",
        );
        writing.current = false;
        setBusy(false);
        setRefresh((n) => n + 1);
        return;
      }
    }
    setNotice("Checking saved targets…");
    verification.current = { ...draft, acknowledged };
    setRefresh((n) => n + 1);
  }
  const events =
    data?.events.filter(
      (e) =>
        (!filter || filter === e.kind) &&
        [e.id, e.path, e.to, e.target].some((s) =>
          s?.toLowerCase().includes(search.trim().toLowerCase()),
        ),
    ) ?? [];
  const result = (key: string) => t(results[key] ?? "Unavailable");
  return (
    <section className="probe-panel" aria-label={t("Connectivity checks")}>
      <div className="dashboard-heading">
        <h3 tabIndex={-1} id="probe-targets">
          {t("Connectivity checks")}
        </h3>
        {data?.editable && !draft && (
          <button
            type="button"
            className="primary-button"
            disabled={offline}
            onClick={() => {
              setNotice("");
              setDraft({ revision: data.revision, config: data.config });
            }}
          >
            {t("Edit targets")}
          </button>
        )}
      </div>
      {!draft && notice && (
        <p role="status" tabIndex={-1} ref={resultMessage}>
          {t(notice)}
        </p>
      )}
      {offline ? (
        <p role="alert">{t("Monitor unavailable. Retrying…")}</p>
      ) : !data ? (
        <p role="status">{t("Loading checks…")}</p>
      ) : null}
      {data && (
        <>
          {data.stale && <p role="status">{t("Stale measurement")}</p>}
          {!data.editable && (
            <p>{t("Managed by the local configuration file.")}</p>
          )}
          <p>
            {t("Interval (s)")} {data.config.interval_seconds} ·{" "}
            {t("Timeout (s)")} {data.config.timeout_seconds}
          </p>
          <div className="probe-grid">
            {data.config.targets.map((target) => {
              const row = data.history.find(
                (r) => r.revision === data.revision && r.target === target.name,
              );
              const q = data.quality[target.name];
              const missing = offline || data.stale || !row;
              return (
                <article key={target.name} data-probe={target.name}>
                  <div className="dashboard-heading">
                    <strong>{target.name}</strong>
                    <b data-state={missing ? "unknown" : row.result}>
                      {missing
                        ? t("Unavailable")
                        : row.timed_out
                          ? t("Timed out")
                          : result(row.result)}
                    </b>
                  </div>
                  <p>
                    {target.path.toUpperCase()} · {target.kind.toUpperCase()}{" "}
                    {row?.family ? "IPv" + row.family : ""} · {target.address}
                  </p>
                  {(target.query || target.tls_name) && (
                    <p>{target.query || target.tls_name}</p>
                  )}
                  {q?.attempts > 0 && (
                    <dl>
                      {[
                        [t("Latency"), measure(q.latency_ms, "ms")],
                        [t("Jitter"), measure(q.jitter_ms, "ms")],
                        [t("Failed checks"), number(q.loss_percent) + "%"],
                        [t("Timeouts"), q.timeouts + " / " + q.attempts],
                      ].map(([key, v]) => (
                        <div key={key}>
                          <dt>{key}</dt>
                          <dd>{v}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                  {row && (
                    <time dateTime={row.checked_at}>
                      {new Date(row.checked_at).toLocaleString(language)}
                    </time>
                  )}
                </article>
              );
            })}
          </div>
          {draft && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void apply();
              }}
            >
              <fieldset disabled={busy}>
                <legend tabIndex={-1} ref={editor}>
                  {t("Monitor settings")}
                </legend>
                <Editor
                  config={draft.config}
                  locked={blocked}
                  update={(config) => {
                    setDraft({ ...draft, config });
                    setNotice("");
                  }}
                />
                {blocked ? (
                  <p role="alert">
                    {t(notice === uncertain ? uncertain : conflict)}
                  </p>
                ) : (
                  notice && <p role="status">{t(notice)}</p>
                )}
                <div className="dashboard-actions">
                  <button
                    type="submit"
                    className="primary-button"
                    disabled={
                      offline ||
                      blocked ||
                      !different(data.config, draft.config)
                    }
                  >
                    {t("Apply settings")}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setDraft(undefined);
                      setNotice("");
                    }}
                  >
                    {t("Cancel")}
                  </button>
                </div>
              </fieldset>
            </form>
          )}
        </>
      )}
      <h3 tabIndex={-1} id="probe-events">
        {t("Outages and path changes")}
      </h3>
      {data && (
        <>
          {data.incomplete && (
            <p role="alert">{t("Some switch records are unavailable.")}</p>
          )}
          <div className="dashboard-actions">
            <label>
              {t("Event type")}
              <select
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              >
                <option value="">{t("All events")}</option>
                {["outage", "recovered", "switch"].map((k) => (
                  <option key={k} value={k}>
                    {result(k)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {t("Target, path or ID")}
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <button
              type="button"
              disabled={!events.length}
              onClick={() => exportEvents(events)}
            >
              {t("Export events")}
            </button>
          </div>
          {!events.length ? (
            <p>{t("No matching events.")}</p>
          ) : (
            <ol>
              {events.map((e) => (
                <li key={e.id + e.kind} data-event={e.kind}>
                  <time dateTime={e.at}>
                    {new Date(e.at).toLocaleString(language)}
                  </time>{" "}
                  <strong>{result(e.kind)}</strong> · {e.target} · {e.path}
                  {e.to && " → " + e.to} · {result(e.reason)}{" "}
                  <code>{e.id}</code>
                </li>
              ))}
            </ol>
          )}
        </>
      )}
    </section>
  );
}

function Editor({
  config,
  locked,
  update,
}: {
  config: Config;
  locked: boolean;
  update: (config: Config) => void;
}) {
  const { t } = useLocale();
  const targets = config.targets;
  const replace = (i: number, patch: Partial<Target>) =>
    update({
      ...config,
      targets: targets.map((x, j) => (j === i ? { ...x, ...patch } : x)),
    });
  return (
    <fieldset className="probe-fields" disabled={locked}>
      <p>
        {t(
          "WAN ports 80, 443, 853 or 8443. DNS uses port 53. LAN allows private IP echo only. Local allows TCP 127.0.0.1:11080.",
        )}
      </p>
      <div className="dashboard-actions">
        {(["interval_seconds", "timeout_seconds"] as const).map((key) => (
          <label key={key}>
            {t(key === "interval_seconds" ? "Interval (s)" : "Timeout (s)")}
            <input
              type="number"
              required
              min={key === "interval_seconds" ? 5 : 1}
              max={key === "interval_seconds" ? 3600 : 30}
              value={config[key] || ""}
              onChange={(e) =>
                update({ ...config, [key]: Number(e.target.value) })
              }
            />
          </label>
        ))}
      </div>
      {targets.map((x, i) => (
        <div className="probe-editor" key={i}>
          <label>
            {t("Target name")}
            <input
              required
              maxLength={64}
              value={x.name}
              onChange={(e) => replace(i, { name: e.target.value })}
            />
          </label>
          <label>
            {t("Path")}
            <select
              value={x.path}
              onChange={(e) => replace(i, { path: e.target.value })}
            >
              {paths.map((p) => (
                <option key={p} value={p}>
                  {p.toUpperCase()}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("Probe")}
            <select
              value={x.kind}
              onChange={(e) =>
                replace(i, {
                  kind: e.target.value,
                  query: undefined,
                  tls_name: undefined,
                })
              }
            >
              {["tcp", "https", "dns", "icmp"].map((k) => (
                <option key={k} value={k}>
                  {k.toUpperCase()}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t(x.kind === "icmp" ? "Host or IP" : "Host and port")}
            <input
              required
              maxLength={260}
              value={x.address}
              onChange={(e) => replace(i, { address: e.target.value })}
            />
          </label>
          {x.kind === "https" && (
            <label>
              {t("TLS name")}
              <input
                maxLength={253}
                value={x.tls_name ?? ""}
                onChange={(e) => replace(i, { tls_name: e.target.value })}
              />
            </label>
          )}
          {x.kind === "dns" && (
            <label>
              {t("DNS query")}
              <input
                required
                maxLength={253}
                value={x.query ?? ""}
                onChange={(e) => replace(i, { query: e.target.value })}
              />
            </label>
          )}
          <button
            type="button"
            disabled={targets.length === 1}
            onClick={() =>
              update({ ...config, targets: targets.filter((_, j) => j !== i) })
            }
          >
            {t("Remove target")}
          </button>
        </div>
      ))}
      <button
        type="button"
        disabled={targets.length >= 16}
        onClick={() =>
          update({
            ...config,
            targets: [
              ...targets,
              { name: "", kind: "tcp", path: "wan", address: "" },
            ],
          })
        }
      >
        {t("Add target")}
      </button>
    </fieldset>
  );
}
