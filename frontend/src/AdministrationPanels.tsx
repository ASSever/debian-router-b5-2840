import { failureReport } from "./diagnosticData";
import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { jsonBody } from "./api";
import { BackupReport, type Estimate } from "./BackupReport";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useApi } from "./auth";
import BackupSchedule from "./BackupSchedule";
import RestoreBackup from "./RestoreBackup";

export function FailureReport() {
  const { t } = useLocale();
  return (
    <Download
      label={t("Download failure report")}
      filename="router-failure-report.json"
      endpoint="/api/diagnostics/report"
      errorMessage="The failure report could not be downloaded. Try again."
    />
  );
}

export function SystemPanel({
  onRestored,
}: {
  onRestored: (messages: string[]) => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [estimate, setEstimate] = useState<Estimate | null>();
  const [generation, setGeneration] = useState(0);
  const refresh = () => {
    setEstimate(undefined);
    setGeneration((n) => n + 1);
  };
  useEffect(() => {
    const controller = new AbortController();
    void api("/api/backup/estimate", {
      signal: controller.signal,
      timeoutMs: 35000,
    })
      .then(async (res) => {
        if (!res.ok) throw Error();
        const data = (await res.json()) as Estimate;
        if (
          !data.report?.version ||
          !data.encrypted_bytes ||
          !data.schedule_revision
        )
          throw Error();
        if (!controller.signal.aborted) setEstimate(data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setEstimate(null);
      });
    return () => controller.abort();
  }, [api, generation]);
  return (
    <section className="status-card management-card">
      <h2>{t("System backup")}</h2>
      <p role="status">
        {t(
          estimate === undefined
            ? "Estimating backup…"
            : estimate
              ? "Estimated contents for both backup methods"
              : "Backup estimate unavailable.",
        )}
      </p>
      {estimate && (
        <>
          <BackupReport report={estimate.report} estimate />
          <p>
            {t("Estimated encrypted size")} ≤ {estimate.encrypted_bytes} B ·{" "}
            {t("Free on router")}{" "}
            {estimate.free === null ? t("Unknown") : estimate.free + " B"}
          </p>
          <p>
            {t(
              "Manual copies go to this browser. Anyone with the passphrase can open the encrypted file.",
            )}
          </p>
          {estimate.encryption_required && <p>{t("Encryption required.")}</p>}
        </>
      )}
      <button
        type="button"
        className="refresh-button"
        disabled={estimate === undefined}
        onClick={refresh}
      >
        {t("Refresh estimate")}
      </button>
      <div className="dashboard-actions">
        <Download
          label={t("Download backup")}
          filename="router-backup.zip"
          endpoint="/api/backup"
          method="POST"
          ready={!!estimate}
          onSent={refresh}
          errorMessage="The backup could not be downloaded. Try again after pending changes are resolved."
        >
          {t(
            "This ZIP is unencrypted and may contain credentials. Keep it private.",
          )}
        </Download>
      </div>
      <RestoreBackup onRestored={onRestored} />
      <BackupSchedule
        estimate={estimate}
        refreshEstimate={refresh}
        generation={generation}
      />
    </section>
  );
}

function Download({
  label,
  filename,
  endpoint,
  method = "GET",
  errorMessage,
  ready = true,
  onSent,
  children,
}: {
  label: string;
  filename: string;
  endpoint: string;
  method?: "GET" | "POST";
  errorMessage: string;
  children?: ReactNode;
  ready?: boolean;
  onSent?: () => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [legacy, setLegacy] = useState(false);
  const [hasPassword, setHasPassword] = useState(false);
  const [hasPassphrase, setHasPassphrase] = useState(false);
  useUnsaved(hasPassword || hasPassphrase);
  const passphrase = useRef<HTMLInputElement>(null);
  const encrypt = method === "POST" && !legacy;
  const password = useRef<HTMLInputElement>(null);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState("");

  const reportJob = useRef<AbortController | null>(null);
  useEffect(() => () => reportJob.current?.abort(), []);
  const [verified, setVerified] = useState(false);
  const download = async () => {
    if (reportJob.current) return;
    setVerified(false);
    const key = passphrase.current?.value ?? "";
    if (passphrase.current) passphrase.current.value = "";
    setHasPassphrase(false);
    if (
      encrypt &&
      (key.length < 14 || new TextEncoder().encode(key).length > 512)
    ) {
      setError("Use 14 or more characters, up to 512 bytes.");
      return;
    }
    const controller = method === "GET" ? new AbortController() : null;
    reportJob.current = controller;
    setDownloading(true);
    setError("");
    try {
      if (method === "POST" && password.current) {
        const body = jsonBody({
          action: "backup",
          password: password.current.value,
        });
        password.current.value = "";
        setHasPassword(false);
        const grant = await api("/api/auth/archive-permit", {
          method: "POST",
          ...body,
        });
        if (!grant.ok) {
          setError("Operation denied. Check the password and refresh.");
          return;
        }
      }
      const response = await api(encrypt ? endpoint + "/encrypted" : endpoint, {
        ...(encrypt ? jsonBody({ passphrase: key }) : {}),
        method,
        signal: controller?.signal,
        timeoutMs: method === "POST" ? 140_000 : 25_000,
      });
      if (controller?.signal.aborted) return;
      if (response.status === 401 || response.status === 403) {
        setError("Sign in as administrator to download this file.");
        return;
      }
      if (response.status === 409 && method === "POST") {
        setError(
          "Configuration busy or changed. Retry with a new authorization.",
        );
        return;
      }
      if (legacy && response.status === 422) {
        setError(
          "These settings require encryption. Clear the legacy ZIP checkbox and enter a backup passphrase.",
        );
        return;
      }
      if (!response.ok) throw new Error("Download unavailable");
      const file = controller
        ? await failureReport(response)
        : await response.blob();
      if (controller?.signal.aborted) return;
      if (method === "POST") {
        const digest = await crypto.subtle.digest(
          "SHA-256",
          await file.arrayBuffer(),
        );
        const hex = Array.from(new Uint8Array(digest), (n) =>
          n.toString(16).padStart(2, "0"),
        ).join("");
        if (!file.size || hex !== response.headers.get("X-Backup-SHA256")) {
          setError("File check failed. Download cancelled.");
          return;
        }
      }
      const url = URL.createObjectURL(file);
      const link = document.createElement("a");
      link.href = url;
      link.download = encrypt ? filename + ".age" : filename;
      link.click();
      if (method === "POST") setVerified(true);
      window.setTimeout(URL.revokeObjectURL, 1000, url);
    } catch {
      if (!controller?.signal.aborted) setError(errorMessage);
    } finally {
      reportJob.current = null;
      setDownloading(false);
      onSent?.();
    }
  };

  return (
    <div>
      {method === "POST" && (
        <label>
          {t("Administrator password")}
          <input
            ref={password}
            onInput={(event) => setHasPassword(!!event.currentTarget.value)}
            type="password"
            autoComplete="current-password"
            disabled={downloading}
          />
        </label>
      )}
      {method === "POST" && (
        <>
          <label>
            <input
              type="checkbox"
              checked={legacy}
              disabled={downloading}
              onChange={(event) => {
                setHasPassphrase(false);
                setLegacy(event.target.checked);
              }}
            />
            {t("Legacy ZIP without encryption")}
          </label>
          {encrypt && (
            <>
              <label>
                {t("New backup passphrase")}
                <input
                  type="password"
                  autoComplete="new-password"
                  ref={passphrase}
                  onInput={(event) =>
                    setHasPassphrase(!!event.currentTarget.value)
                  }
                  disabled={downloading}
                />
              </label>
              <p>
                {t("Use 14 or more characters, up to 512 bytes.")}{" "}
                {t("Keep this passphrase separately. It cannot be recovered.")}
              </p>
            </>
          )}
        </>
      )}
      <button
        className="refresh-button"
        type="button"
        disabled={downloading || !ready}
        onClick={() => void download()}
      >
        {downloading ? t("Preparing download…") : label}
      </button>
      {downloading && method === "GET" && (
        <button type="button" onClick={() => reportJob.current?.abort()}>
          {t("Cancel")}
        </button>
      )}
      {verified && (
        <p role="status">
          {t("Received bytes verified. Check that the file was saved.")}
        </p>
      )}
      {legacy && <p role="alert">{children}</p>}
      {error && <p role="alert">{t(error)}</p>}
    </div>
  );
}
