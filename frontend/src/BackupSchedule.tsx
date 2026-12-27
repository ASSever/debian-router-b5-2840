import { BackupHistory, type Estimate, type Evidence } from "./BackupReport";
import DraftForm from "./DraftForm";
import { useState, useEffect, type FormEvent } from "react";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import { jsonBody } from "./api";

type Config = {
  revision: string;
  enabled: boolean;
  recipient: string;
  hours: number;
  keep: number;
  mib: number;
};
type Status = Evidence & {
  config: Config;
  count: number;
  bytes: number;
  latest: number;
  failed: boolean;
};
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
}: {
  estimate?: Estimate | null;
  refreshEstimate: () => void;
  generation: number;
}) {
  const api = useApi(),
    { t } = useLocale();
  const [status, setStatus] = useState<Status>();
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [enabled, setEnabled] = useState<boolean>();
  const [limit, setLimit] = useState<number>();
  useEffect(() => {
    const controller = new AbortController();
    void api(endpoint, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) throw Error();
        const data = (await res.json()) as Status;
        if (!data.config?.revision) throw Error();
        if (!controller.signal.aborted) {
          setStatus((previous) =>
            previous && previous.config.revision !== data.config.revision
              ? previous
              : data,
          );
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setNote("Backup schedule unavailable.");
      });
    return () => controller.abort();
  }, [api, generation]);
  const current =
    estimate && status && estimate.schedule_revision === status.config.revision;
  const needsEstimate = enabled ?? status?.config.enabled;
  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!status || busy) return;
    const form = e.currentTarget,
      fields = new FormData(form);
    const config: Config = {
      revision: status.config.revision,
      enabled: fields.has("enabled"),
      recipient: String(fields.get("recipient")).trim(),
      hours: Number(fields.get("hours")),
      keep: Number(fields.get("keep")),
      mib: Number(fields.get("mib")),
    };
    const body = jsonBody({
      config,
      password: fields.get("password"),
      confirm: fields.has("confirm"),
    });
    form.querySelector<HTMLInputElement>("input[name=password]")!.value = "";
    form.querySelector<HTMLInputElement>("input[name=confirm]")!.checked =
      false;
    setBusy(true);
    setNote("");
    try {
      const res = await api(endpoint, { method: "PUT", ...body });
      if (!res.ok) throw Error();
      const data = (await res.json()) as Status;
      if (!data.config?.revision) throw Error();
      setStatus(data);
      setEnabled(undefined);
      setLimit(undefined);
      refreshEstimate();
      setNote("Backup schedule verified.");
    } catch {
      setNote("Schedule not confirmed. Check the recipient and refresh.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <h3>{t("Automatic encrypted backups")}</h3>
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => {
          setStatus(undefined);
          setEnabled(undefined);
          setLimit(undefined);
          setNote("");
          refreshEstimate();
        }}
      >
        {t("Refresh")}
      </button>
      {status && (
        <>
          <p>
            {t(status.config.enabled ? "Enabled" : "Disabled")} · {status.count}{" "}
            / {(status.bytes / 1048576).toFixed(2)} MiB
          </p>
          {status.latest > 0 && (
            <p>
              {t("Latest backup")}{" "}
              {new Date(status.latest * 1000).toLocaleString()}
            </p>
          )}
          {status.history && <BackupHistory status={status} />}
          {estimate && !current && (
            <p role="alert">
              {t("Schedule changed. Refresh before enabling.")}
            </p>
          )}
          {current && (
            <p>
              {t("Estimated encrypted size")} ≤ {estimate.encrypted_bytes} B ·{" "}
              {t("Storage limit (MiB)")} {limit ?? status.config.mib}
            </p>
          )}
          {current &&
            (estimate.encrypted_bytes >
              (limit ?? status.config.mib) * 1048576 ||
              (estimate.free !== null &&
                estimate.encrypted_bytes > estimate.free)) && (
              <p role="alert">
                {t("Estimated size exceeds available space or quota.")}
              </p>
            )}
          {status.failed && <p role="alert">{t("Automatic backup failed.")}</p>}
          <DraftForm
            key={status.config.revision}
            className="dashboard-login"
            onSubmit={(e) => void save(e)}
          >
            <label>
              <input
                name="enabled"
                type="checkbox"
                onChange={(event) => setEnabled(event.target.checked)}
                defaultChecked={status.config.enabled}
              />
              {t("Enable local schedule")}
            </label>
            <label>
              {t("Public age recipient")}
              <input
                name="recipient"
                autoComplete="off"
                spellCheck={false}
                defaultValue={status.config.recipient}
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
            {limits.map(([key, label, max]) => (
              <label key={key}>
                {t(label)}
                <input
                  name={key}
                  type="number"
                  onChange={
                    key === "mib"
                      ? (event) => setLimit(event.target.valueAsNumber || 0)
                      : undefined
                  }
                  defaultValue={status.config[key]}
                  min={1}
                  max={max}
                  required
                />
              </label>
            ))}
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
            <button
              type="submit"
              className="refresh-button"
              disabled={busy || (!!needsEstimate && !current)}
            >
              {t("Save schedule")}
            </button>
          </DraftForm>
        </>
      )}
      {note && <p role="status">{t(note)}</p>}
    </>
  );
}
