import { BackupHistory, type Estimate } from "./BackupReport";
import {
  isSchedule,
  matches,
  type Schedule,
  type ScheduleState,
} from "./backupArchive";
import { useState, useEffect, useRef, type FormEvent } from "react";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import { jsonBody } from "./api";
import { useUnsaved } from "./drafts";

const endpoint = "/api/backup/schedule";
const limits = [
  ["hours", "Interval in hours", 720],
  ["keep", "Copies to keep", 64],
  ["mib", "Storage limit (MiB)", 4096],
] as const;

export default function BackupSchedule({
  estimate,
  refreshEstimate,
  generation,
  locked,
  toggle,
}: {
  estimate?: Estimate | null;
  refreshEstimate: () => void;
  generation: number;
  locked: boolean;
  toggle: (start: boolean) => void;
}) {
  const api = useApi(),
    { t, language } = useLocale();
  const [status, setStatus] = useState<ScheduleState>();
  const [note, setNote] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [edited, setEdited] = useState<Schedule>();
  const [authorized, setAuthorized] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const password = useRef<HTMLInputElement>(null),
    confirm = useRef<HTMLInputElement>(null);
  const job = useRef<AbortController | null>(null);
  const original = status?.config,
    config = edited ?? original;
  const leave = useUnsaved(
    authorized || !!(edited && original && !matches(edited, original)),
    "schedule",
  );
  function clearApproval() {
    if (password.current) password.current.value = "";
    if (confirm.current) confirm.current.checked = false;
    setAuthorized(false);
  }
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function read() {
      try {
        const res = await api(endpoint, { signal });
        const value: unknown = res.status === 200 ? await res.json() : null;
        if (!isSchedule(value)) throw Error();
        if (signal.aborted) return;
        setFailed(false);
        setStatus(value);
      } catch {
        if (!signal.aborted) setFailed(true);
      }
    }
    const timer = window.setTimeout(() => void read(), 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [api, generation]);
  useEffect(() => {
    window.addEventListener("pagehide", clearApproval);
    return () => {
      window.removeEventListener("pagehide", clearApproval);
      job.current?.abort();
    };
  }, []);
  const stale =
    !!config &&
    (config.revision !== original?.revision ||
      (!!estimate && config.revision !== estimate.schedule_revision));
  const shortage =
    !!estimate &&
    !!config &&
    (estimate.encrypted_bytes > config.mib * 1048576 ||
      (estimate.free !== null && estimate.encrypted_bytes > estimate.free));
  const blocked =
    locked ||
    failed ||
    stale ||
    uncertain ||
    !config ||
    (config.enabled && (!estimate || shortage));
  function change(patch: Partial<Schedule>) {
    if (!config) return;
    clearApproval();
    setNote("");
    setEdited({ ...config, ...patch });
  }
  function reload() {
    clearApproval();
    setStatus(undefined);
    setEdited(undefined);
    setNote("");
    setFailed(false);
    setUncertain(false);
    refreshEstimate();
  }
  function authorize() {
    if (!config) return;
    setEdited(config);
    setAuthorized(!!password.current?.value || !!confirm.current?.checked);
  }
  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (
      blocked ||
      !config ||
      job.current ||
      !password.current?.value ||
      !confirm.current?.checked
    )
      return;
    const input = { ...config, recipient: config.recipient.trim() };
    const body = jsonBody({
      config: input,
      password: password.current.value,
      confirm: true,
    });
    clearApproval();
    setBusy(true);
    setNote("");
    toggle(true);
    const controller = new AbortController();
    job.current = controller;
    const { signal } = controller;
    try {
      const res = await api(endpoint, { method: "PUT", ...body, signal });
      const result: unknown = res.status === 200 ? await res.json() : null;
      if (
        !isSchedule(result) ||
        !matches(result.config, input) ||
        result.config.revision === input.revision
      )
        throw Error();
      signal.throwIfAborted();
      setStatus(result);
      setEdited(undefined);
      setNote("Backup schedule verified.");
      refreshEstimate();
    } catch {
      if (!signal.aborted) {
        setUncertain(true);
        setNote("Schedule not confirmed. Check the recipient and refresh.");
      }
    } finally {
      job.current = null;
      if (!signal.aborted) {
        setBusy(false);
        toggle(false);
      }
    }
  }
  return (
    <section className="backup-pane" data-schedule aria-busy={busy}>
      <header>
        <h3>{t("Automatic encrypted backups")}</h3>
        <button
          type="button"
          className="refresh-button"
          disabled={locked || (!status && !failed)}
          onClick={() => leave("schedule", reload)}
        >
          {t("Refresh schedule")}
        </button>
      </header>
      {failed && <p role="alert">{t("Backup schedule unavailable.")}</p>}
      {status && config && (
        <>
          <p>
            {t(status.config.enabled ? "Enabled" : "Disabled")} · {status.count}{" "}
            / {(status.bytes / 1048576).toFixed(2)} MiB
            {status.latest > 0 &&
              " · " +
                t("Latest backup") +
                " " +
                new Date(status.latest * 1000).toLocaleString(language)}
          </p>
          {status.failed && <p role="alert">{t("Automatic backup failed.")}</p>}
          {stale && (
            <p role="alert">
              {t("Schedule changed. Refresh before enabling.")}
            </p>
          )}
          <div className="backup-pair">
            <form
              className="dashboard-login backup-settings"
              onSubmit={(e) => void save(e)}
            >
              <fieldset disabled={locked || uncertain || failed || stale}>
                <legend>{t("Local storage policy")}</legend>
                <label>
                  <input
                    name="enabled"
                    type="checkbox"
                    checked={config.enabled}
                    onChange={(event) =>
                      change({ enabled: event.target.checked })
                    }
                  />
                  {t("Enable local schedule")}
                </label>
                <label>
                  {t("Public age recipient")}
                  <input
                    name="recipient"
                    autoComplete="off"
                    spellCheck={false}
                    value={config.recipient}
                    onChange={(event) =>
                      change({ recipient: event.target.value })
                    }
                    required={config.enabled}
                    placeholder="age1…"
                    maxLength={62}
                    pattern="age1[a-z0-9]{58}"
                  />
                </label>
                <p>
                  {t(
                    "Keep the private key offline. Confirm a readable copy with snapshot-protect before rotation. Reserve room for two copies.",
                  )}
                </p>
                <div className="backup-limits">
                  {limits.map(([key, label, max]) => (
                    <label key={key}>
                      {t(label)}
                      <input
                        name={key}
                        type="number"
                        value={config[key] || ""}
                        onChange={(event) =>
                          change({ [key]: event.target.valueAsNumber || 0 })
                        }
                        min={1}
                        max={max}
                        required
                      />
                    </label>
                  ))}
                </div>
                {estimate && !stale && (
                  <p>
                    {t("Estimated encrypted size")} ≤ {estimate.encrypted_bytes}{" "}
                    B · {t("Storage limit (MiB)")} {config.mib}
                  </p>
                )}
                {shortage && !stale && (
                  <p role="alert">
                    {t("Estimated size exceeds available space or quota.")}
                  </p>
                )}
                <label>
                  {t("Administrator password")}
                  <input
                    type="password"
                    autoComplete="current-password"
                    name="password"
                    ref={password}
                    required
                    onInput={authorize}
                  />
                </label>
                <label>
                  <input
                    type="checkbox"
                    name="confirm"
                    required
                    ref={confirm}
                    onChange={authorize}
                  />
                  {t("I confirm this operation")}
                </label>
                <button
                  type="submit"
                  className="refresh-button"
                  disabled={blocked}
                >
                  {t("Save schedule")}
                </button>
              </fieldset>
            </form>
            <BackupHistory status={status} />
          </div>
        </>
      )}
      {note && <p role={uncertain ? "alert" : "status"}>{t(note)}</p>}
    </section>
  );
}
