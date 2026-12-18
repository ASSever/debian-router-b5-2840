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

export default function ProxySubscriptionPanel() {
  const { t, measure, number } = useLocale();
  const api = useApi();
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
              setSourceID(e.target.value);
              setRemember(false);
              setInternal(false);
              setMinutes(
                report?.sources?.find((s) => s.id === e.target.value)
                  ?.interval_minutes ?? 0,
              );
              setSource("");
              setName("");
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
      <ProxyRoutingPanel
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
