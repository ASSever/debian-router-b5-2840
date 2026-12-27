import DraftForm from "./DraftForm";
import { useEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";
type SystemState = {
  api_version: string;
  agent_version: string;
  debian: string;
  kernel: string;
  uptime_seconds: number;
  boot_id: string;
  clock: string;
  zone: string;
  hostname: string;
  ntp: boolean;
  synchronized: boolean;
  updates: number | null;
  maintenance?: {
    available: number | null;
    installed: number | null;
    age_hours: number | null;
    interrupted: boolean | null;
    busy: boolean | null;
    low_space: boolean | null;
    reboot: boolean | null;
  };
  revision: string;
  allowed: string;
  pending: boolean;
  rebooting: boolean;
};
const endpoint = "/api/system";
const actions: Record<string, string> = {
  hostname: "Host name",
  timezone: "Time zone",
  ntp: "NTP",
  reboot: "Reboot",
};
export default function SystemOverview() {
  const api = useApi(),
    { t } = useLocale();
  const [data, setData] = useState<SystemState>();
  const m = data?.maintenance;
  const flag = (value?: boolean | null) =>
    t(value == null ? "Unknown" : value ? "Yes" : "No");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [generation, refresh] = useState(0);
  const [boot, setBoot] = useState("");
  const job = useRef<AbortController | null>(null);
  useEffect(() => {
    const c = new AbortController();
    job.current = c;
    async function check() {
      const deadline = Date.now() + 180000;
      do {
        try {
          const r = await api(endpoint, { signal: c.signal, timeoutMs: 8000 });
          await requireOK(r);
          const current: SystemState = await r.json();
          if (c.signal.aborted) return;
          setData(current);
          if (!boot) return;
          if (current.boot_id !== boot) {
            setBoot("");
            setNotice("Reconnected after reboot.");
            return;
          }
          if (!current.rebooting) {
            setBoot("");
            setNotice("Reboot was canceled or failed.");
            return;
          }
        } catch {
          if (c.signal.aborted) return;
          if (!boot) {
            setData(undefined);
            setNotice("Unable to read system status.");
            return;
          }
        }
        await new Promise((resolve) => setTimeout(resolve, 3000));
      } while (!c.signal.aborted && Date.now() < deadline);
      if (!c.signal.aborted) {
        setBoot("");
        setNotice("Could not confirm a new boot. Check the console.");
      }
    }
    void check();
    return () => {
      c.abort();
      job.current?.abort();
      job.current = null;
    };
  }, [api, generation, boot]);
  async function apply(form: HTMLFormElement) {
    if (!data || busy || boot) return;
    const action = data.allowed;
    const c = new AbortController();
    job.current = c;
    const fields = new FormData(form);
    const body = jsonBody({
      action,
      value: fields.get("value") ?? "",
      revision: data.revision,
      confirm: fields.has("confirm"),
      password: fields.get("password"),
    });
    form.reset();
    setBusy(true);
    setNotice("");
    try {
      const r = await api(endpoint, {
        method: "POST",
        signal: c.signal,
        timeoutMs: 20000,
        ...body,
      });
      if (c.signal.aborted) return;
      if (!r.ok) {
        const err = await r.json();
        setNotice(
          err.error === "system_restore_failed"
            ? "Restore failed. Check the console."
            : err.error === "system_rolled_back"
              ? "Previous setting restored."
              : r.status === 409
                ? "System busy or state changed. Reload before retrying."
                : r.status === 400
                  ? "Invalid system setting."
                  : "Request denied or unavailable. Check authorization and refresh.",
        );
        return;
      }
      const next: SystemState = await r.json();
      if (action === "reboot") {
        setBoot(data.boot_id);
        setNotice("Waiting for the router to restart…");
      } else {
        setData(next);
        setNotice("Setting verified.");
      }
    } catch {
      if (!c.signal.aborted)
        setNotice("Outcome unknown. Refresh before retrying.");
    } finally {
      if (!c.signal.aborted) {
        setBusy(false);
        refresh((x) => x + 1);
      }
    }
  }
  return (
    <section
      className="probe-panel"
      data-system=""
      aria-label={t("System status")}
    >
      <h2>{t("System status")}</h2>
      <button
        type="button"
        disabled={busy || !!boot}
        onClick={() => {
          setNotice("");
          refresh((x) => x + 1);
        }}
      >
        {t("Refresh")}
      </button>
      <p role="status">{notice ? t(notice) : data ? "" : t("Loading…")}</p>
      {data && (
        <>
          <div className="probe-grid">
            <article>
              <h3>{data.hostname}</h3>
              <dl>
                {[
                  ["API", data.api_version],
                  ["Agent", data.agent_version],
                  ["Debian", data.debian],
                  ["Kernel", data.kernel],
                  ["Updates in local APT index", data.updates ?? "—"],
                ].map(([key, v]) => (
                  <div key={key}>
                    <dt>{t(String(key))}</dt>
                    <dd>{v || v === 0 ? v : "—"}</dd>
                  </div>
                ))}
              </dl>
              <h4>{t("Debian maintenance")}</h4>
              <dl>
                {[
                  ["Security updates available", m?.available ?? t("Unknown")],
                  [
                    "Installed at latest indexed security version",
                    m?.installed ?? t("Unknown"),
                  ],
                  ["Security index age (hours)", m?.age_hours ?? t("Unknown")],
                  ["APT or dpkg lock held", flag(m?.busy)],
                  ["Incomplete package state", flag(m?.interrupted)],
                  [
                    "Under 256 MiB free on /, /var or /boot",
                    flag(m?.low_space),
                  ],
                  ["Reboot requested by packages", flag(m?.reboot)],
                ].map(([label, value]) => (
                  <div key={label}>
                    <dt>{t(String(label))}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
              <p>
                {t(
                  "Local indexes only. Check Debian updates in a terminal. Updating the router app does not upgrade Debian.",
                )}
              </p>
              <p>Boot ID</p>
              <code data-boot-id="">{data.boot_id}</code>
            </article>
            <article>
              <h3>{t("Router time")}</h3>
              <time>{data.clock.split(".")[0].replace("T", " ")}</time>
              <p>{data.zone}</p>
              <dl>
                <div>
                  <dt>{t("System uptime")}</dt>
                  <dd>{data.uptime_seconds} s</dd>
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
            </article>
          </div>
          {data.pending || data.rebooting ? (
            <p role="alert">
              {t("Pending operation. System changes and reboot are blocked.")}
            </p>
          ) : !data.allowed ? (
            <p>
              {t(
                "Read only. Each change requires a local one-time permit and the administrator password.",
              )}
            </p>
          ) : (
            <DraftForm
              key={data.revision}
              onSubmit={(e) => {
                e.preventDefault();
                void apply(e.currentTarget);
              }}
            >
              <fieldset disabled={busy || !!boot}>
                <legend>{t(actions[data.allowed])}</legend>
                {data.allowed === "reboot" ? (
                  <p role="alert">
                    {t(
                      "All connections including SSH will drop. Check console access before rebooting.",
                    )}
                  </p>
                ) : data.allowed === "ntp" ? (
                  <label>
                    NTP
                    <select name="value" defaultValue={data.ntp ? "yes" : "no"}>
                      <option value="yes">{t("Enabled")}</option>
                      <option value="no">{t("Disabled")}</option>
                    </select>
                  </label>
                ) : (
                  <label>
                    {t(actions[data.allowed])}
                    <input
                      name="value"
                      required
                      maxLength={data.allowed === "hostname" ? 63 : 64}
                      defaultValue={
                        data.allowed === "hostname" ? data.hostname : data.zone
                      }
                    />
                  </label>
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
                <label>
                  <input type="checkbox" name="confirm" required />
                  {t("I confirm this operation")}
                </label>
                <button data-system-apply="" type="submit">
                  {t(data.allowed === "reboot" ? "Reboot" : "Apply")}
                </button>
              </fieldset>
            </DraftForm>
          )}
        </>
      )}
    </section>
  );
}
