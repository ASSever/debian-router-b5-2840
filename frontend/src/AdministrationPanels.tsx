import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { failureReport } from "./diagnosticData";
import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { jsonBody } from "./api";
import { BackupReport, type Estimate } from "./BackupReport";
import { allowed, isEstimate, verifiedBackup } from "./backupArchive";
import { useApi } from "./auth";
import BackupSchedule from "./BackupSchedule";
import RestoreBackup from "./RestoreBackup";
import "./backup.css";

function offer(file: Blob, name: string) {
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  try {
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export function FailureReport() {
  const api = useApi(),
    { t } = useLocale();
  const job = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => () => job.current?.abort(), []);
  async function download() {
    if (job.current) return;
    const controller = new AbortController();
    job.current = controller;
    setBusy(true);
    setError("");
    try {
      const response = await api("/api/diagnostics/report", {
        signal: controller.signal,
        timeoutMs: 25000,
      });
      if ([401, 403].includes(response.status)) {
        setError("Sign in as administrator to download this file.");
        return;
      }
      if (!response.ok) throw Error();
      const blob = await failureReport(response);
      if (!controller.signal.aborted) offer(blob, "router-failure-report.json");
    } catch {
      if (!controller.signal.aborted)
        setError("The failure report could not be downloaded. Try again.");
    } finally {
      setBusy(false);
      job.current = null;
    }
  }
  return (
    <div>
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => void download()}
      >
        {t(busy ? "Preparing download…" : "Download failure report")}
      </button>
      {busy && (
        <button type="button" onClick={() => job.current?.abort()}>
          {t("Cancel")}
        </button>
      )}
      {error && <p role="alert">{t(error)}</p>}
    </div>
  );
}

export function SystemPanel({
  onRestored,
}: {
  onRestored: (messages: string[]) => void;
}) {
  const { t, number } = useLocale(),
    api = useApi();
  const [estimate, setEstimate] = useState<Estimate | null>();
  const [estimateBusy, setEstimateBusy] = useState(false);
  const [generation, setGeneration] = useState(0);
  const [active, setActive] = useState<"download" | "schedule">();
  const refresh = () => {
    setEstimate(undefined);
    setGeneration((n) => n + 1);
  };
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function read() {
      try {
        const res = await api("/api/backup/estimate", {
          signal,
          timeoutMs: 35000,
        });
        const data: unknown = res.status === 200 ? await res.json() : null;
        if (signal.aborted) return;
        setEstimateBusy(res.status === 409);
        setEstimate(isEstimate(data) ? data : null);
      } catch {
        if (!signal.aborted) {
          setEstimateBusy(false);
          setEstimate(null);
        }
      }
    }
    const timer = window.setTimeout(() => void read(), 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [api, generation]);
  return (
    <section
      id="backup-workspace"
      className="status-card management-card backup-workspace"
      aria-labelledby="backup-heading"
    >
      <header>
        <h2 id="backup-heading">{t("System backup")}</h2>
        <span>ZIP · age · SHA-256</span>
      </header>
      <p>
        {t(
          "For device recovery, use a backup archive. Check its contents and prepare credentials separately. JSON and YAML only describe settings.",
        )}
      </p>
      <div className="backup-pair">
        <section
          className="backup-pane"
          data-estimate
          aria-busy={estimate === undefined}
        >
          <h3>{t("Contents and space")}</h3>
          <p role={estimate === null ? "alert" : "status"}>
            {t(
              estimate === undefined
                ? "Estimating backup…"
                : estimate
                  ? "Estimated contents for both backup methods"
                  : estimateBusy
                    ? "Configuration busy. Refresh the estimate after the operation finishes."
                    : "Backup estimate unavailable.",
            )}
          </p>
          {estimate && (
            <>
              <dl className="backup-size">
                <div>
                  <dt>{t("Estimated encrypted size")}</dt>
                  <dd>≤ {number(estimate.encrypted_bytes)} B</dd>
                </div>
                <div>
                  <dt>{t("Free on router")}</dt>
                  <dd>
                    {estimate.free === null
                      ? t("Unknown")
                      : number(estimate.free) + " B"}
                  </dd>
                </div>
              </dl>
              <BackupReport report={estimate.report} estimate />
              {estimate.encryption_required && (
                <p role="status">{t("Encryption required.")}</p>
              )}
            </>
          )}
          <button
            type="button"
            className="refresh-button"
            disabled={estimate === undefined || !!active}
            onClick={refresh}
          >
            {t("Refresh estimate")}
          </button>
        </section>
        <BackupDownload
          estimate={estimate}
          locked={!!active}
          toggle={(start) => setActive(start ? "download" : undefined)}
          refresh={refresh}
        />
      </div>
      <RestoreBackup onRestored={onRestored} locked={!!active} />
      <BackupSchedule
        estimate={estimate}
        generation={generation}
        refreshEstimate={refresh}
        locked={!!active}
        toggle={(start) => setActive(start ? "schedule" : undefined)}
      />
    </section>
  );
}

function BackupDownload({
  estimate,
  locked,
  toggle,
  refresh,
}: {
  estimate?: Estimate | null;
  locked: boolean;
  toggle: (start: boolean) => void;
  refresh: () => void;
}) {
  const { t } = useLocale(),
    api = useApi();
  const job = useRef<AbortController | null>(null);
  const password = useRef<HTMLInputElement>(null),
    key = useRef<HTMLInputElement>(null);
  const [legacy, setLegacy] = useState<Estimate>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [receipt, setReceipt] = useState<{ filename: string; hex: string }>();
  const [dirty, setDirty] = useState(false);
  useUnsaved(dirty);
  const encrypted =
    legacy !== estimate || estimate?.encryption_required !== false;
  function clear() {
    if (password.current) password.current.value = "";
    if (key.current) key.current.value = "";
    setDirty(false);
  }
  useLayoutEffect(() => {
    const reset = () => {
      clear();
      setLegacy(undefined);
      setReceipt(undefined);
    };
    window.addEventListener("pagehide", reset);
    return () => {
      window.removeEventListener("pagehide", reset);
      job.current?.abort();
    };
  }, []);
  async function download() {
    if (!estimate || job.current || locked) return;
    const secret = password.current?.value ?? "";
    const phrase = key.current?.value ?? "";
    clear();
    setReceipt(undefined);
    setError("");
    if (!secret) {
      setError("Enter the administrator password to authorize this download.");
      return;
    }
    if (
      encrypted &&
      ([...phrase].length < 14 || new TextEncoder().encode(phrase).length > 512)
    ) {
      setError("Use 14 or more characters, up to 512 bytes.");
      return;
    }
    const controller = new AbortController();
    job.current = controller;
    const { signal } = controller;
    setBusy(true);
    toggle(true);
    try {
      if (!(await allowed(api, "backup", secret, signal))) {
        setError("Operation denied. Check the password and refresh.");
        return;
      }
      const response = await api(
        encrypted ? "/api/backup/encrypted" : "/api/backup",
        {
          method: "POST",
          signal,
          timeoutMs: 140000,
          ...(encrypted ? jsonBody({ passphrase: phrase }) : {}),
        },
      );
      if (response.status === 401 || response.status === 403) {
        setError("Sign in as administrator to download this file.");
        return;
      }
      if (response.status === 409) {
        setError(
          "Configuration busy or changed. Retry with a new authorization.",
        );
        return;
      }
      if (!encrypted && response.status === 422) {
        setError(
          "These settings require encryption. Enter a backup passphrase and authorize again.",
        );
        return;
      }
      if (!response.ok) throw Error();
      const file = await verifiedBackup(response, encrypted);
      if (!file) {
        setError("File check failed. Download cancelled.");
        return;
      }
      signal.throwIfAborted();
      offer(file.file, file.filename);
      setReceipt({ filename: file.filename, hex: file.hex });
    } catch {
      if (!signal.aborted)
        setError(
          "The backup could not be downloaded. Try again after pending changes are resolved.",
        );
    } finally {
      job.current = null;
      if (!signal.aborted) {
        toggle(false);
        setBusy(false);
        refresh();
      }
    }
  }
  return (
    <section className="backup-pane" data-download aria-busy={busy}>
      <h3>{t("Manual download")}</h3>
      <p>
        {t(
          "Manual copies go to this browser. Anyone with the passphrase can open the encrypted file.",
        )}
      </p>
      <label>
        <input
          type="checkbox"
          checked={!encrypted}
          disabled={locked || !estimate || estimate.encryption_required}
          onChange={(event) => {
            clear();
            setReceipt(undefined);
            setError("");
            setLegacy(
              event.target.checked ? (estimate ?? undefined) : undefined,
            );
          }}
        />
        {t("Legacy ZIP without encryption")}
      </label>
      {encrypted ? (
        <>
          <label>
            {t("New backup passphrase")}
            <input
              type="password"
              autoComplete="new-password"
              ref={key}
              disabled={locked || !estimate}
              onInput={() =>
                setDirty(!!key.current?.value || !!password.current?.value)
              }
            />
          </label>
          <p>
            {t("Use 14 or more characters, up to 512 bytes.")}{" "}
            {t("Keep this passphrase separately. It cannot be recovered.")}
          </p>
        </>
      ) : (
        <p role="alert">
          {t(
            "This ZIP is unencrypted and may contain credentials. Keep it private.",
          )}
        </p>
      )}
      <label>
        {t("Administrator password")}
        <input
          type="password"
          autoComplete="current-password"
          ref={password}
          disabled={locked || !estimate}
          onInput={() =>
            setDirty(!!key.current?.value || !!password.current?.value)
          }
        />
      </label>
      <p>
        {t(
          "One authorization covers one download. The browser checks SHA-256 before saving.",
        )}
      </p>
      <div className="backup-actions">
        <button
          className="refresh-button"
          type="button"
          disabled={locked || !estimate}
          onClick={() => void download()}
        >
          {t(busy ? "Preparing download…" : "Download backup")}
        </button>
        <button
          type="button"
          className="refresh-button"
          disabled={locked}
          onClick={() => {
            clear();
            setLegacy(undefined);
            setError("");
            setReceipt(undefined);
          }}
        >
          {t("Clear fields")}
        </button>
      </div>
      {error && <p role="alert">{t(error)}</p>}
      {receipt && (
        <div role="status" data-checksum>
          <p>{t("Received bytes verified. Check that the file was saved.")}</p>
          <code>
            {receipt.filename} · SHA-256 {receipt.hex}
          </code>
        </div>
      )}
    </section>
  );
}
