import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import { useEffect, useState, type FormEvent } from "react";
import ProxyRoutingPanel from "./ProxyRoutingPanel";

import { endpoint, reasons, validReport, type Report } from "./proxyCatalog";
import ProxyServers, { type Probes } from "./ProxyServers";
import "./proxyWorkspace.css";
export default function ProxySubscriptionPanel() {
  const { t, number, language } = useLocale();
  const api = useApi();
  const [probes, setProbes] = useState<Probes>({
    busy: false,
    stale: false,
    status: {},
  });
  const [editing, setEditing] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [uncertain, setUncertain] = useState(false);
  const [conflict, setConflict] = useState(false);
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
  const selected = report?.sources?.find((s) => s.id === sourceID);
  const writing = !!name.trim() || !!source || remember || internal;
  const dirty = writing || minutes !== (selected?.interval_minutes ?? 0);
  const switchItem = useUnsaved(dirty, "source");
  const stale = probes.stale || uncertain || conflict;
  const locked = busy || loading || !report || stale;
  const freeze = locked || probes.busy || editing;
  function reset() {
    setName("");
    setSource("");
    setSourceID("");
    setRemember(false);
    setInternal(false);
    setMinutes(0);
    setError("");
    setFailed(null);
  }
  function reload() {
    if (editing || busy || probes.busy || loading) return;
    switchItem("source", () => {
      reset();
      setLoading(true);
      setReport(null);
      setProbes({ busy: false, stale: false, status: {} });
      setRefresh((x) => x + 1);
    });
  }
  useEffect(() => {
    const controller = new AbortController();
    void api(endpoint, { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error();
        const saved = (await response.json()) as Report;
        if (!validReport(saved)) throw Error();
        if (!controller.signal.aborted) {
          setReport(saved);
          setUncertain(false);
          setConflict(false);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setError("Saved subscription is unavailable.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [api, refresh]);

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
    const row = report?.rows.find(
      (r) => r.source_id === id && r.server_id === serverID,
    );
    if (
      !freeze &&
      !dirty &&
      window.confirm(
        t("Remove this entry from the saved list?") +
          " " +
          sourceLabel(id) +
          (serverID ? " · #" + row?.line : ""),
      )
    )
      await updateSource({ remove: true, source_id: id, server_id: serverID });
  }
  async function updateSource(change: Record<string, unknown>) {
    if (freeze || !report) return;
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
        if (!validReport(result)) throw Error();
        const reread = await api(endpoint, { cache: "no-store" });
        if (!reread.ok) throw Error();
        const actual = await reread.json();
        if (!validReport(actual) || actual.id !== result.id) throw Error();
        reset();
        setProbes({ busy: false, stale: false, status: {} });
        setReport(actual);
        if (change.action) {
          const src = (actual as Report).sources?.find(
            (s) => s.id === change.source_id,
          );
          setSourceID(src?.id ?? "");
          setMinutes(src?.interval_minutes ?? 0);
        }
      } else if (response.status === 422) {
        if (Array.isArray(result?.rows)) setFailed(result as Report);
        setError(
          "No entries imported. Any previously saved subscription was kept.",
        );
      } else {
        if (result.error === "subscription_changed") setConflict(true);
        if (response.status >= 500) setUncertain(true);
        setError(
          reasons[result.error as string] ??
            "Unable to import the subscription.",
        );
      }
    } catch {
      setUncertain(true);
      setError("Unable to import the subscription.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      className="static-wan-form proxy-workspace"
      aria-labelledby="proxy-subscription-title"
    >
      <div className="proxy-heading">
        <h3 id="proxy-subscription-title">{t("Proxy subscription")}</h3>
        <button
          className="refresh-button"
          type="button"
          disabled={editing || probes.busy || busy || loading}
          onClick={reload}
        >
          {t("Reload sources")}
        </button>
      </div>
      <p className="static-wan-note">
        {t(
          "HTTPS checks test a server. They do not select a route or prove which path a client uses.",
        )}
      </p>
      {report && (
        <dl className="proxy-stats">
          {[
            [t("Subscription sources"), number(report.sources?.length ?? 0)],
            [t("Servers"), number(report.imported)],
            [t("Rejected"), number(report.rejected)],
          ].map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
      )}
      {loading && <p role="status">{t("Loading…")}</p>}
      {editing && (
        <p role="status">
          {t("Close the profile editor before changing sources.")}
        </p>
      )}
      {uncertain && (
        <p role="alert">
          {t("Result unknown. Reload sources before another change.")}
        </p>
      )}
      <form
        className="static-wan-form"
        autoComplete="off"
        onSubmit={importSubscription}
      >
        <fieldset className="proxy-import" disabled={freeze}>
          <legend>{t("Subscription sources")}</legend>
          <label className="static-wan-field">
            {t("Subscription source")}
            <select
              value={sourceID}
              disabled={freeze}
              onChange={(e) => {
                const id = e.target.value;
                switchItem("source", () => {
                  setSourceID(id);
                  setRemember(false);
                  setInternal(false);
                  setMinutes(
                    report?.sources?.find((s) => s.id === id)
                      ?.interval_minutes ?? 0,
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
              autoComplete="off"
            />
          </label>
          {selected?.managed && (
            <fieldset className="static-wan-form proxy-fields" disabled={dirty}>
              <legend>{t("Subscription updates")}</legend>
              <p>
                {t(
                  selected.internal ? "Pinned internal HTTPS" : "Public HTTPS",
                )}{" "}
                · {t("Current interval in minutes")}{" "}
                {selected.interval_minutes ?? 0}
              </p>
              {selected.last_refresh && (
                <p>
                  {t("Last attempt")}{" "}
                  {new Date(selected.last_refresh * 1000).toLocaleString(
                    language,
                  )}
                </p>
              )}
              {selected.next_refresh && (
                <p>
                  {t("Next attempt")}{" "}
                  {new Date(selected.next_refresh * 1000).toLocaleString(
                    language,
                  )}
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
              disabled={dirty}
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
                writing ||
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
              disabled={freeze || source.trim() === ""}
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
          {dirty && (
            <button
              type="button"
              className="refresh-button"
              onClick={() => switchItem("source", reset)}
            >
              {t("Clear form")}
            </button>
          )}
        </fieldset>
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
      {report?.rows.length ? (
        <ProxyServers
          key={refresh + "-" + report.id}
          report={report}
          locked={locked}
          canRemove={!editing && !dirty}
          remove={remove}
          onProbes={setProbes}
        />
      ) : report ? (
        <p role="status">{t("No servers imported.")}</p>
      ) : null}
      <ProxyRoutingPanel
        batchStatus={probes.status}
        locked={locked}
        onEditing={setEditing}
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
