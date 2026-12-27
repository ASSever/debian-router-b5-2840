import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import { useEffect, useState, type FormEvent } from "react";
import ProxyRoutingPanel from "./ProxyRoutingPanel";

const endpoint = "/api/proxy/subscription";
const reasons: Record<string, string> = {
  refresh_limited: "Wait ten seconds between refreshes.",
  server_in_use:
    "Remove this server from the active profile before replacing or deleting it.",
  proxy_profile_unavailable: "Cannot check active profile dependencies.",
  invalid_subscription:
    "Enter a list of server links or a Base64 subscription.",
  invalid_subscription_url: "Use an HTTPS subscription URL on a public host.",
  subscription_fetch_failed: "The subscription could not be downloaded.",
  subscription_too_large: "The subscription exceeds the size or entry limit.",
  subscription_import_in_progress: "Another subscription import is running.",
  subscription_storage_failed:
    "The router could not access the saved subscription.",
  unauthorized: "Sign in again to import a subscription.",
  invalid_server_uri: "Invalid server link.",
  invalid_server_port: "Invalid server port.",
  invalid_server_credentials: "Invalid or missing server credential.",
  invalid_server_options: "Invalid server options.",
  unsupported_server_options: "Unsupported server options.",
  unsupported_protocol: "Unsupported protocol.",
  line_too_long: "Server link is too long.",
  provider_options_unverified:
    "Provider-specific options require review before use.",
  subscription_changed:
    "The saved subscription changed. Reload before checking.",
  subscription_busy: "Another proxy operation is in progress.",
  server_not_found: "The selected entry is no longer available.",
  server_dns_failed: "The router could not resolve the server address.",
  nonpublic_destination: "The server must resolve to a public address.",
  unsupported_options: "The selected entry requires unsupported options.",
  worker_unavailable: "The sing-box check could not start.",
  config_rejected: "sing-box rejected the test configuration.",
  worker_start_failed: "The temporary proxy did not become ready.",
  proxy_request_failed: "The HTTPS request through this server failed.",
  unexpected_http_status: "The test destination returned an unexpected status.",
  timed_out: "The check timed out.",
  canceled: "The check was canceled.",
};

type Report = {
  id?: string;
  imported: number;
  rejected: number;
  sources?: {
    id: string;
    name: string;
    managed?: boolean;
    internal?: boolean;
    interval_minutes?: number;
    last_refresh?: number;
    next_refresh?: number;
    failure?: string;
  }[];
  rows: {
    server_id?: number;
    source_id?: string;
    line: number;
    protocol?: string;
    error?: string;
    warning?: string;
  }[];
};

type CheckResult = {
  status: "passed" | "failed";
  reason?: string;
  elapsed_ms: number;
};

const protocolNames: Record<string, string> = {
  vless: "VLESS",
  hysteria2: "Hysteria2",
};

type Batch = {
  generation: string;
  revision: string;
  target: string;
  running: boolean;
  stale: boolean;
  results: {
    line: number;
    status: string;
    reason?: string;
    elapsed_ms: number;
    checked_at?: number;
  }[];
};

function BatchChecks({
  revision,
  servers,
  onResults,
}: {
  revision: string;
  servers: { id: number; label: string }[];
  onResults: (results: Record<number, string>) => void;
}) {
  const { t, measure } = useLocale();
  const api = useApi();
  const [chosen, setChosen] = useState<number[]>([]);
  const [batch, setBatch] = useState<Batch | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const url = endpoint + "/batch";
  useEffect(() => {
    if (sending) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const response = await api(url, { signal: controller.signal });
        if (!response.ok) throw new Error();
        const snapshot = (await response.json()) as Batch;
        if (controller.signal.aborted) return;
        setBatch(snapshot.generation ? snapshot : null);
        setError("");
        if (snapshot.running) timer = setTimeout(load, 1000);
      } catch {
        if (!controller.signal.aborted)
          setError("Unable to read check results.");
      }
    }
    void load();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [api, sending, url]);
  const stale = batch && (batch.stale || batch.revision !== revision);
  useEffect(() => {
    onResults(
      Object.fromEntries(
        (stale ? [] : (batch?.results ?? [])).map((r) => [r.line, r.status]),
      ),
    );
  }, [batch, stale, onResults]);
  async function submit() {
    setSending(true);
    try {
      const response = await api(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          batch?.running
            ? { cancel: batch.generation }
            : { revision, servers: chosen },
        ),
      });
      const data = await response.json();
      if (!response.ok) {
        setMessage(reasons[data.error] ?? "Unable to check this server.");
        return;
      }
      setMessage("");
      setBatch(data);
    } catch {
      setMessage("Unable to check this server.");
    } finally {
      setSending(false);
    }
  }
  const [message, setMessage] = useState("");
  const results = stale
    ? []
    : [...(batch?.results ?? [])].sort((a, b) => {
        const rank = (r: typeof a) =>
          r.status === "passed" ? r.elapsed_ms : Infinity;
        return rank(a) - rank(b);
      });
  return (
    <fieldset>
      <legend>{t("Batch HTTPS checks")}</legend>
      <p>{t("Select up to 32 servers. Two checks run at a time.")}</p>
      {servers.map((s) => (
        <label key={s.id}>
          <input
            type="checkbox"
            checked={chosen.includes(s.id)}
            disabled={
              sending ||
              batch?.running ||
              (!chosen.includes(s.id) && chosen.length >= 32)
            }
            onChange={(e) =>
              setChosen(
                e.target.checked
                  ? [...chosen, s.id]
                  : chosen.filter((id) => id !== s.id),
              )
            }
          />
          {s.label}
        </label>
      ))}
      <button
        type="button"
        disabled={sending || (!batch?.running && !chosen.length)}
        onClick={() => void submit()}
      >
        {t(batch?.running ? "Cancel checks" : "Check selected servers")}
      </button>
      {(message || error) && <p role="alert">{t(message || error)}</p>}
      {stale && (
        <p role="status">
          {t("The saved subscription changed. Reload before checking.")}
        </p>
      )}
      {batch && !stale && (
        <>
          <p>
            {batch.target} · {batch.generation.slice(0, 8)}
          </p>
          <ol>
            {results.map((r) => (
              <li key={r.line}>
                {servers.find((s) => s.id === r.line)?.label} ·{" "}
                {r.status === "passed"
                  ? t("HTTPS check passed in {elapsed}.", {
                      elapsed: measure(r.elapsed_ms, "ms"),
                    })
                  : r.status === "failed"
                    ? t(reasons[r.reason ?? ""] ?? "The HTTPS check failed.")
                    : t(r.status === "queued" ? "Queued" : "Checking…")}
                {r.checked_at
                  ? " · " + new Date(r.checked_at * 1000).toLocaleString()
                  : ""}
              </li>
            ))}
          </ol>
        </>
      )}
    </fieldset>
  );
}

export default function ProxySubscriptionPanel() {
  const { t, measure, number } = useLocale();
  const api = useApi();
  const [batchStatus, setBatchStatus] = useState<Record<number, string>>({});
  const [failed, setFailed] = useState<Report | null>(null);
  const [remember, setRemember] = useState(false);
  const [internal, setInternal] = useState(false);
  const [minutes, setMinutes] = useState(0);
  const [sourceID, setSourceID] = useState("");
  const [name, setName] = useState("");
  const [source, setSource] = useState("");
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const switchItem = useUnsaved(
    !!name.trim() ||
      !!source ||
      remember ||
      internal ||
      minutes !==
        (report?.sources?.find((s) => s.id === sourceID)?.interval_minutes ??
          0),
    "source",
  );
  const [checking, setChecking] = useState<number | null>(null);
  const [checks, setChecks] = useState<Record<number, string | CheckResult>>(
    {},
  );

  useEffect(() => {
    const controller = new AbortController();
    void api(endpoint, { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error();
        const saved = (await response.json()) as Report;
        if (!controller.signal.aborted) setReport(saved);
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setError("Saved subscription is unavailable.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [api]);

  const selected = report?.sources?.find((s) => s.id === sourceID);
  function sourceLabel(id?: string) {
    const src = report?.sources?.find((s) => s.id === id);
    return src ? src.name + " · " + src.id.slice(0, 8) : "";
  }
  async function importSubscription(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await updateSource({
      source,
      name,
      source_id: sourceID,
      remember,
      internal,
      interval_minutes: remember ? minutes : 0,
    });
  }
  async function remove(id: string, serverID?: number) {
    if (window.confirm(t("Remove this entry from the saved list?")))
      await updateSource({ remove: true, source_id: id, server_id: serverID });
  }
  async function updateSource(change: Record<string, unknown>) {
    setBusy(true);
    setError("");
    setSource("");
    setFailed(null);
    try {
      const response = await api(endpoint, {
        method: "POST",
        timeoutMs: 25_000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...change, revision: report?.id ?? "" }),
      });
      const result = await response.json();
      if (response.ok) {
        setBatchStatus({});
        setReport(result as Report);
        setSourceID(String(change.action ? change.source_id : ""));
        setRemember(false);
        setInternal(false);
        if (!change.action) setMinutes(0);
        setName("");
        setChecks({});
      } else if (response.status === 422) {
        setFailed(result as Report);
        setError(
          "No entries imported. Any previously saved subscription was kept.",
        );
      } else {
        setError(
          reasons[result.error as string] ??
            "Unable to import the subscription.",
        );
      }
    } catch {
      setError("Unable to import the subscription.");
    } finally {
      setBusy(false);
    }
  }

  async function checkServer(line: number) {
    setChecking(line);
    setChecks((previous) => ({ ...previous, [line]: "Checking…" }));
    try {
      const response = await api(`${endpoint}/check`, {
        method: "POST",
        timeoutMs: 20_000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ line, subscription_id: report?.id ?? "" }),
      });
      const result = await response.json();
      const message = response.ok
        ? (result as CheckResult)
        : (reasons[result.error as string] ?? "Unable to check this server.");
      setChecks((previous) => ({ ...previous, [line]: message }));
    } catch {
      setChecks((previous) => ({
        ...previous,
        [line]: "Unable to check this server.",
      }));
    } finally {
      setChecking(null);
    }
  }

  return (
    <section
      className="static-wan-form"
      aria-labelledby="proxy-subscription-title"
    >
      <h3 id="proxy-subscription-title">{t("Proxy subscription")}</h3>
      <form className="static-wan-form" onSubmit={importSubscription}>
        <label className="static-wan-field">
          {t("Subscription source")}
          <select
            value={sourceID}
            disabled={busy || loading}
            onChange={(e) => {
              const id = e.target.value;
              switchItem("source", () => {
                setSourceID(id);
                setRemember(false);
                setInternal(false);
                setMinutes(
                  report?.sources?.find((s) => s.id === id)?.interval_minutes ??
                    0,
                );
                setSource("");
                setName("");
              });
            }}
          >
            <option value="">{t("Add a new source")}</option>
            {report?.sources?.map((src) => (
              <option key={src.id} value={src.id}>
                {sourceLabel(src.id)}
              </option>
            ))}
          </select>
        </label>
        <label className="static-wan-field">
          {t("Source label (optional)")}
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={48}
            disabled={busy}
          />
        </label>
        {selected?.managed && (
          <fieldset
            className="static-wan-form proxy-fields"
            disabled={busy || checking !== null}
          >
            <legend>{t("Subscription updates")}</legend>
            <p>
              {t(selected.internal ? "Pinned internal HTTPS" : "Public HTTPS")}{" "}
              · {t("Current interval in minutes")}{" "}
              {selected.interval_minutes ?? 0}
            </p>
            {selected.last_refresh && (
              <p>
                {t("Last attempt")}{" "}
                {new Date(selected.last_refresh * 1000).toLocaleString()}
              </p>
            )}
            {selected.next_refresh && (
              <p>
                {t("Next attempt")}{" "}
                {new Date(selected.next_refresh * 1000).toLocaleString()}
              </p>
            )}
            {selected.failure && (
              <p>
                {t(
                  reasons[selected.failure] ??
                    "The subscription could not be downloaded.",
                )}
              </p>
            )}
            <button
              type="button"
              className="refresh-button"
              onClick={() =>
                void updateSource({ source_id: sourceID, action: "refresh" })
              }
            >
              {t("Refresh subscription now")}
            </button>
          </fieldset>
        )}
        {sourceID && (
          <button
            type="button"
            className="refresh-button"
            disabled={busy || checking !== null}
            onClick={() => void remove(sourceID)}
          >
            {t("Remove source")}
          </button>
        )}
        <label className="static-wan-field">
          {t("Subscription URL or contents")}
          <textarea
            value={source}
            onChange={(event) => setSource(event.target.value)}
            rows={3}
            maxLength={262144}
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="none"
            disabled={busy}
            required
          />
        </label>
        <label>
          <input
            type="checkbox"
            checked={internal}
            disabled={busy}
            onChange={(e) => setInternal(e.target.checked)}
          />{" "}
          {t("Use the operator-pinned internal HTTPS source")}
        </label>
        <label>
          <input
            type="checkbox"
            checked={remember}
            disabled={busy}
            onChange={(e) => {
              setRemember(e.target.checked);
              setMinutes(0);
            }}
          />{" "}
          {t("Save the HTTPS URL privately for refreshes")}
        </label>
        {(remember || selected?.managed) && (
          <label className="static-wan-field">
            {t("Interval in minutes (0 disables scheduling)")}
            <input
              type="number"
              value={minutes}
              min={0}
              max={10080}
              step={1}
              required
              disabled={busy}
              onChange={(e) => setMinutes(Number(e.target.value))}
            />
          </label>
        )}
        {selected?.managed && (
          <button
            type="button"
            className="refresh-button"
            disabled={
              busy ||
              checking !== null ||
              !Number.isInteger(minutes) ||
              minutes < 0 ||
              minutes > 10080
            }
            onClick={() =>
              void updateSource({
                source_id: sourceID,
                action: "schedule",
                interval_minutes: minutes,
              })
            }
          >
            {t("Save schedule")}
          </button>
        )}
        <p className="static-wan-note">
          {t(
            "Paste one VLESS or Hysteria2 link, a list, Base64 or a public HTTPS URL. Only the selected source is replaced.",
          )}
        </p>
        <div className="static-wan-actions">
          <button
            className="primary-button"
            type="submit"
            disabled={
              busy || loading || checking !== null || source.trim() === ""
            }
          >
            {t(
              busy
                ? "Importing…"
                : sourceID
                  ? "Replace selected source"
                  : "Import subscription",
            )}
          </button>
        </div>
      </form>
      {error && (
        <p
          role="alert"
          className="static-wan-feedback static-wan-feedback--error"
        >
          {t(error)}
        </p>
      )}
      {failed?.rows.map((row) => (
        <p key={row.line}>
          {t("Line")} {row.line} ·{" "}
          {t(reasons[row.error ?? ""] ?? "Invalid entry.")}
        </p>
      ))}
      {report && report.rows.length > 0 && (
        <div>
          <p role="status">
            {t("{imported} imported · {rejected} rejected", {
              imported: number(report.imported),
              rejected: number(report.rejected),
            })}
          </p>
          <ul
            aria-label={t("Subscription import results")}
            className="interface-list"
          >
            {report.rows.map((row) => {
              const id = row.server_id ?? row.line;
              const check = checks[id];
              return (
                <li key={(row.source_id ?? "") + ":" + row.line}>
                  {sourceLabel(row.source_id)} {t("Line") + " "}
                  {row.line}
                  {row.protocol ? ` · ${protocolNames[row.protocol]}` : ""}
                  {" · "}
                  {row.error ? (
                    t(reasons[row.error] ?? "Invalid entry.")
                  ) : (
                    <span aria-live="polite">
                      {typeof check === "string" || !check
                        ? t(check ?? "Connectivity unchecked.")
                        : check.status === "passed"
                          ? t("HTTPS check passed in {elapsed}.", {
                              elapsed: measure(check.elapsed_ms, "ms"),
                            })
                          : t(
                              reasons[check.reason ?? ""] ??
                                "The HTTPS check failed.",
                            )}
                    </span>
                  )}
                  {row.warning &&
                    " " +
                      t(
                        reasons[row.warning] ?? "Review this entry before use.",
                      )}
                  {!row.error && (
                    <>
                      {" "}
                      <button
                        className="refresh-button"
                        type="button"
                        aria-label={t("Check server on line {line}", {
                          line: number(row.line),
                        })}
                        disabled={busy || checking !== null}
                        onClick={() => void checkServer(id)}
                      >
                        {t("Check server")}
                      </button>
                      {row.source_id && row.server_id && (
                        <button
                          className="refresh-button"
                          type="button"
                          disabled={busy || checking !== null}
                          onClick={() => void remove(row.source_id!, id)}
                        >
                          {t("Remove server")}
                        </button>
                      )}
                    </>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
      {report?.id && report.rows.some((row) => row.server_id) && (
        <BatchChecks
          key={"batch-" + report.id}
          revision={report.id}
          onResults={setBatchStatus}
          servers={report.rows.flatMap((row) =>
            row.server_id
              ? [
                  {
                    id: row.server_id,
                    label:
                      sourceLabel(row.source_id) +
                      " #" +
                      row.line +
                      " · " +
                      protocolNames[row.protocol ?? ""],
                  },
                ]
              : [],
          )}
        />
      )}
      <ProxyRoutingPanel
        batchStatus={batchStatus}
        key={report?.id}
        servers={report?.rows
          ?.filter((row) => !row.error)
          .map((row) => ({
            line: row.server_id ?? row.line,
            label: sourceLabel(row.source_id) + " #" + row.line,
            protocol: row.protocol,
          }))}
        subscriptionID={report?.id ?? ""}
      />
    </section>
  );
}
