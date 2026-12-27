import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { jsonBody } from "./api";
import { useRef, useState, type ReactNode } from "react";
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
  return (
    <section className="status-card management-card">
      <h2>{t("System backup")}</h2>
      <div className="dashboard-actions">
        <Download
          label={t("Download backup")}
          filename="router-backup.zip"
          endpoint="/api/backup"
          method="POST"
          errorMessage="The backup could not be downloaded. Try again after pending changes are resolved."
        >
          {t(
            "This ZIP is unencrypted and may contain credentials. Keep it private.",
          )}
        </Download>
      </div>
      <RestoreBackup onRestored={onRestored} />
      <BackupSchedule />
    </section>
  );
}

function Download({
  label,
  filename,
  endpoint,
  method = "GET",
  errorMessage,
  children,
}: {
  label: string;
  filename: string;
  endpoint: string;
  method?: "GET" | "POST";
  errorMessage: string;
  children?: ReactNode;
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

  const download = async () => {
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
        timeoutMs: method === "POST" ? 140_000 : 25_000,
      });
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
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = encrypt ? filename + ".age" : filename;
      link.click();
      window.setTimeout(URL.revokeObjectURL, 1000, url);
    } catch {
      setError(errorMessage);
    } finally {
      setDownloading(false);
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
        disabled={downloading}
        onClick={() => void download()}
      >
        {downloading ? t("Preparing download…") : label}
      </button>
      {legacy && <p role="alert">{children}</p>}
      {error && <p role="alert">{t(error)}</p>}
    </div>
  );
}
