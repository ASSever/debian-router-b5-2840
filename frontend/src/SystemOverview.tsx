import { useCallback, useEffect, useRef, useState } from "react";
import DraftForm from "./DraftForm";
import { useUnsaved } from "./drafts";
import { useApi } from "./auth";
import { jsonBody } from "./api";
import { usePanelRead } from "./usePanelRead";
import { useNetworkTransaction } from "./networkTransaction";
import { useLocale } from "./locale";
import SystemResources from "./SystemResources";
import {
  maintenanceActions as actions,
  matchesSetting,
  permitted,
  systemSnapshot,
  type SystemState,
} from "./systemStatus";
import "./systemOverview.css";

const endpoint = "/api/system";
type Boot = { deadline: number };
type Notice = { text: string; failed?: boolean };
const unknown = "Outcome unknown. Refresh before retrying.";
const unconfirmed = "Could not confirm a new boot. Check the console.";

function failure(status: number, code: string) {
  switch (code) {
    case "system_restore_failed":
      return "Restore failed. Check the console.";
    case "system_rolled_back":
      return "Previous setting restored.";
    case "system_locked":
    case "system_changed":
      return "Permit expired or settings changed. Refresh and check local authorization.";
    case "system_auth_failed":
      return "Request denied or unavailable. Check authorization and refresh.";
  }
  if (status === 409)
    return "System busy or state changed. Reload before retrying.";
  if (status === 400) return "Invalid system setting.";
  return status >= 500
    ? unknown
    : "Request denied or unavailable. Check authorization and refresh.";
}

export default function SystemOverview() {
  const api = useApi(),
    { t, measure } = useLocale();
  const network = useNetworkTransaction();
  const [data, setData] = useState<SystemState>();
  const [notice, setNotice] = useState<Notice>();
  const [busy, setBusy] = useState(false);
  const [watch, setWatch] = useState<Boot>();
  const [pass, setPass] = useState(0);
  const submit = useRef(false);
  const rebootID = useRef("");
  const [edit, setEdit] = useState(0);
  const feedback = useRef<HTMLParagraphElement>(null);
  const leave = useUnsaved(false, "system");
  const receive = useCallback((value: SystemState) => {
    const next = systemSnapshot(value);
    setData(next);
    if (rebootID.current && next.boot_id !== rebootID.current) {
      rebootID.current = "";
      setWatch(undefined);
      setNotice({ text: "Reconnected after reboot." });
    } else if (rebootID.current && !next.rebooting) {
      rebootID.current = "";
      setWatch(undefined);
      setNotice({ text: "Reboot was canceled or failed.", failed: true });
    }
  }, []);
  const read = usePanelRead(endpoint, receive, {
    revision: String(pass),
    timeoutMs: 8000,
  });
  // Only a locally submitted reboot enables polling. Hidden pages defer reads.
  useEffect(() => {
    if (!watch) return;
    const until = window.setTimeout(
      () => {
        rebootID.current = "";
        setWatch(undefined);
        setNotice({ text: unconfirmed, failed: true });
      },
      Math.max(0, watch.deadline - Date.now()),
    );
    return () => window.clearTimeout(until);
  }, [watch]);
  useEffect(() => {
    if (!watch || read.blocked) return;
    const timer = window.setTimeout(() => setPass((n) => n + 1), 3000);
    return () => window.clearTimeout(timer);
  }, [watch, read.blocked, pass]);
  const action = data && permitted(data);
  const locked =
    busy ||
    !!watch ||
    read.blocked ||
    !!read.error ||
    network.blocked ||
    !!notice?.failed;
  const flag = (v?: boolean | null) =>
    t(v == null ? "Unknown" : v ? "Yes" : "No");
  const m = data?.maintenance;

  function reload() {
    if (busy || watch || read.blocked) return;
    leave("system", () => {
      setNotice(undefined);
      setEdit((n) => n + 1);
      read.refresh();
    });
  }

  async function apply(form: HTMLFormElement) {
    if (!data || !action || locked || submit.current) return;
    const fields = new FormData(form);
    const value = String(fields.get("value") ?? "");
    if (!fields.has("confirm") || !fields.get("password")) return;
    const body = jsonBody({
      action,
      value,
      revision: data.revision,
      confirm: true,
      password: fields.get("password"),
    });
    submit.current = true;
    form.reset();
    setBusy(true);
    setNotice(undefined);
    try {
      const response = await api(endpoint, {
        method: "POST",
        timeoutMs: 20000,
        ...body,
      });
      if (!response.ok) {
        const result = await response.json();
        setNotice({
          text: failure(response.status, result.error),
          failed: true,
        });
        return;
      }
      const next = systemSnapshot(await response.json());
      if (
        next.boot_id !== data.boot_id ||
        next.allowed ||
        !matchesSetting(action, value, next)
      )
        throw Error();
      if (action === "reboot") {
        if (response.status !== 202) throw Error();
        rebootID.current = data.boot_id;
        setWatch({ deadline: Date.now() + 180000 });
        setNotice({ text: "Waiting for the router to restart…" });
      } else {
        if (
          response.status !== 200 ||
          next.rebooting ||
          next.revision === data.revision
        )
          throw Error();
        setNotice({ text: "Setting verified." });
      }
    } catch {
      setNotice({ text: unknown, failed: true });
    } finally {
      setBusy(false);
      submit.current = false;
      setPass((n) => n + 1);
      requestAnimationFrame(() => feedback.current?.focus());
    }
  }

  return (
    <section
      className="static-wan-form node-panel"
      data-system=""
      aria-labelledby="node-title"
    >
      <div className="node-head">
        <h2 id="node-title">{t("System status")}</h2>
        <button
          type="button"
          className="refresh-button"
          disabled={busy || !!watch || read.blocked}
          onClick={reload}
        >
          {t("Refresh")}
        </button>
      </div>
      <p
        className="node-feedback"
        tabIndex={-1}
        ref={feedback}
        role={notice?.failed ? "alert" : "status"}
      >
        {notice ? t(notice.text) : read.loading || busy ? t("Loading…") : ""}
      </p>
      {read.error && !watch && (
        <p role="alert">
          {t("Unable to read system status.")}{" "}
          {data && !read.denied && t("The displayed data may be out of date.")}
        </p>
      )}
      {data && !read.denied && (
        <>
          <div className="node-facts">
            <div className="node-block">
              <h3>
                <bdi>{data.hostname}</bdi>
              </h3>
              <dl>
                {[
                  ["API", data.api_version],
                  ["Agent", data.agent_version],
                  ["Debian", data.debian],
                  ["Kernel", data.kernel],
                ].map(([k, v]) => (
                  <div key={k}>
                    <dt>{t(k)}</dt>
                    <dd>{v}</dd>
                  </div>
                ))}
              </dl>
              <p>{t("Boot ID")}</p>
              <code data-boot-id="">{data.boot_id}</code>
            </div>
            <div className="node-block">
              <h3>{t("Router time")}</h3>
              <time dateTime={data.clock}>
                {data.clock.slice(0, 19).replace("T", " ")}
              </time>
              <dl>
                <div>
                  <dt>{t("Time zone")}</dt>
                  <dd>{data.zone}</dd>
                </div>
                <div>
                  <dt>{t("System uptime")}</dt>
                  <dd>{measure(data.uptime_seconds, "s")}</dd>
                </div>
                <div>
                  <dt>NTP</dt>
                  <dd>{t(data.ntp ? "Enabled" : "Disabled")}</dd>
                </div>
              </dl>
              <p>
                {t(
                  data.synchronized
                    ? "Clock synchronized"
                    : "Clock not synchronized",
                )}
              </p>
            </div>
          </div>
          {!watch && <SystemResources key={data.boot_id} />}
          <div className="node-block node-packages">
            <h3>{t("Debian maintenance")}</h3>
            <dl>
              {[
                ["Updates in local APT index", data.updates ?? t("Unknown")],
                ["Security updates available", m?.available ?? t("Unknown")],
                [
                  "Installed at latest indexed security version",
                  m?.installed ?? t("Unknown"),
                ],
                ["Security index age (hours)", m?.age_hours ?? t("Unknown")],
                ["APT or dpkg lock held", flag(m?.busy)],
                ["Incomplete package state", flag(m?.interrupted)],
                ["Under 256 MiB free on /, /var or /boot", flag(m?.low_space)],
                ["Reboot requested by packages", flag(m?.reboot)],
              ].map(([label, v]) => (
                <div key={label}>
                  <dt>{t(String(label))}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
            </dl>
            <p>
              {t(
                "Local indexes only. Check Debian updates in a terminal. Updating the router app does not upgrade Debian.",
              )}
            </p>
          </div>
          <div className="node-block node-permit">
            <h3>{t("Local authorization")}</h3>
            {data.pending || data.rebooting || network.active ? (
              <p role="alert">
                {t("Pending operation. System changes and reboot are blocked.")}
              </p>
            ) : !action ? (
              <p>
                {t(
                  "Read only. Each change requires a local one-time permit and the administrator password.",
                )}
              </p>
            ) : (
              <p>
                {t(
                  "One action is permitted for five minutes from local authorization. The router checks the permit on submission.",
                )}
              </p>
            )}
            <ul>
              {Object.entries(actions).map(([key, label]) => (
                <li key={key} data-permitted={action === key && !locked}>
                  <span>{t(label)}</span>
                  <strong>
                    {t(action === key && !locked ? "Permitted" : "Locked")}
                  </strong>
                </li>
              ))}
            </ul>
            {action && network.blocked && !network.active && (
              <p role="status">
                {t("Waiting for confirmation that no operation is active.")}
              </p>
            )}
            {action && !watch && !read.error && !notice?.failed && (
              <DraftForm
                key={data.revision + ":" + edit}
                draftScope="system"
                onSubmit={(e) => {
                  e.preventDefault();
                  void apply(e.currentTarget);
                }}
              >
                <fieldset disabled={locked}>
                  <legend>{t(actions[action])}</legend>
                  {action === "reboot" ? (
                    <p role="alert">
                      {t(
                        "All connections including SSH will drop. Check console access before rebooting.",
                      )}
                    </p>
                  ) : action === "ntp" ? (
                    <>
                      <p>
                        {t("An incorrect clock can interrupt HTTPS access.")}
                      </p>
                      <label>
                        NTP
                        <select
                          name="value"
                          defaultValue={data.ntp ? "yes" : "no"}
                        >
                          <option value="yes">{t("Enabled")}</option>
                          <option value="no">{t("Disabled")}</option>
                        </select>
                      </label>
                    </>
                  ) : (
                    <>
                      {action === "hostname" && (
                        <p>
                          {t(
                            "Changing the host name leaves DNS and the certificate unchanged.",
                          )}
                        </p>
                      )}
                      <label>
                        {t(actions[action])}
                        <input
                          name="value"
                          required
                          maxLength={action === "hostname" ? 63 : 64}
                          defaultValue={
                            action === "hostname" ? data.hostname : data.zone
                          }
                        />
                      </label>
                    </>
                  )}
                  <label>
                    {t("Administrator password")}
                    <input
                      type="password"
                      autoComplete="current-password"
                      name="password"
                      required
                    />
                  </label>
                  <label className="node-confirm">
                    <input type="checkbox" name="confirm" required />
                    {t("I confirm this operation")}
                  </label>
                  <div className="node-buttons">
                    <button
                      data-system-apply=""
                      className="primary-button"
                      type="submit"
                    >
                      {t(action === "reboot" ? "Reboot" : "Apply")}
                    </button>
                    <button type="reset">{t("Reset form")}</button>
                  </div>
                </fieldset>
              </DraftForm>
            )}
          </div>
        </>
      )}
    </section>
  );
}
