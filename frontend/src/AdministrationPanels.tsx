import { useLocale } from "./locale";
import { useState, type ReactNode } from "react";
import { useApi } from "./auth";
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
          {t("The backup can contain credentials. Store it securely.")}
        </Download>
      </div>
      <RestoreBackup onRestored={onRestored} />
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
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState("");

  const download = async () => {
    setDownloading(true);
    setError("");
    try {
      const response = await api(endpoint, {
        method,
        timeoutMs: method === "POST" ? 140_000 : 25_000,
      });
      if (response.status === 401 || response.status === 403) {
        setError("Sign in as administrator to download this file.");
        return;
      }
      if (!response.ok) throw new Error("Download unavailable");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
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
      <button
        className="refresh-button"
        type="button"
        disabled={downloading}
        onClick={() => void download()}
      >
        {downloading ? t("Preparing download…") : label}
      </button>
      {children && <p>{children}</p>}
      {error && <p role="alert">{t(error)}</p>}
    </div>
  );
}
