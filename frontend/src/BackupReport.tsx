import { useLocale } from "./locale";

export type Report = {
  version: number;
  bytes: number;
  included: string[] | null;
  excluded: string[] | null;
  missing: string[] | null;
  secrets: "legacy" | "references";
  integrity: boolean;
  decrypted: boolean;
};
export type Estimate = {
  report: Report;
  encrypted_bytes: number;
  free: number | null;
  encryption_required: boolean;
  schedule_revision: string;
};
type Attempt = { at: number; report?: Report; problem?: string };
type Attempts = { success?: Attempt; failure?: Attempt };
type Item = {
  name: string;
  bytes: number;
  at: number;
  verified_at?: number;
  recipient?: string;
  report?: Report;
};
export type Evidence = {
  history: { scheduled: Attempts; manual: Attempts };
  history_unavailable: boolean;
  items: Item[] | null;
  restored: number;
  protection_error: boolean;
  protected?: string;
  truncated: boolean;
};

export function BackupReport({
  report,
  estimate = false,
}: {
  report: Report;
  estimate?: boolean;
}) {
  const { t, number } = useLocale();
  return (
    <div style={{ overflowWrap: "anywhere" }}>
      <p>
        ZIP v{report.version} · {number(report.bytes)} B ·{" "}
        {t(
          report.secrets === "references"
            ? "Credentials require separate transfer."
            : "Review credentials in this older format.",
        )}
      </p>
      {!estimate && (
        <p>
          {t(
            report.integrity
              ? "Manifest and checksums verified."
              : "Integrity unknown.",
          )}{" "}
          {t(
            report.decrypted
              ? "Decryption verified."
              : "Decryption not confirmed.",
          )}
        </p>
      )}
      <p>
        {t("Activation has not been tested.")}{" "}
        {t("Dependencies to supply or confirm")} ·{" "}
        {report.missing?.join(", ") || t("Unknown")}
      </p>
      <details>
        <summary>{t("Contents and exclusions")}</summary>
        <p>
          {t("Included classes")} ·{" "}
          {report.included?.join(", ") || t("Unknown")}
        </p>
        <p>
          {t("Excluded classes")} ·{" "}
          {report.excluded?.join(", ") || t("Unknown")}
        </p>
      </details>
    </div>
  );
}

const reasons: Record<string, string> = {
  rotation: "Rotation failed. Check the directory and receipts.",
  protected: "Protect a readable copy and reserve room for another.",
  space: "Storage is full.",
  quota: "Check storage and copy limits.",
  busy: "Configuration busy.",
  encryption: "Encryption required.",
  write: "Download interrupted.",
};

export function BackupHistory({ status }: { status: Evidence }) {
  const { t, language, number } = useLocale();
  const date = (at?: number) =>
    at ? new Date(at * 1000).toLocaleString(language) : t("No record");
  return (
    <div style={{ overflowWrap: "anywhere" }}>
      {status.history_unavailable && (
        <p role="alert">{t("Some history could not be saved or read.")}</p>
      )}
      {status.protection_error && (
        <p role="alert">{t("Protected copy unavailable. Rotation stopped.")}</p>
      )}
      <p>
        {t("Last completed restore")} · {date(status.restored)}
      </p>
      {(["manual", "scheduled"] as const).map((key) => {
        const { success, failure } = status.history[key];
        return (
          <div key={key}>
            <h4>
              {t(key === "manual" ? "Manual downloads" : "Scheduled writes")}
            </h4>
            <p>
              {t("Last success")} · {date(success?.at)}
            </p>
            {success?.report && (
              <details>
                <summary>{t("View verification")}</summary>
                <BackupReport report={success.report} />
              </details>
            )}
            <p>
              {t("Last failure")} · {date(failure?.at)}{" "}
              {failure && t(reasons[failure.problem ?? ""] ?? "Unavailable")}
            </p>
          </div>
        );
      })}
      <p>
        {t(
          "A manual success records delivery by the server. Check your saved file separately.",
        )}
      </p>
      {status.protected && (
        <p>
          {t("Protected from rotation")} · {status.protected}
        </p>
      )}
      {status.items?.map((item) => (
        <details key={item.name}>
          <summary>
            {date(item.at)} · {number(item.bytes)} B ·{" "}
            {t(
              item.verified_at
                ? "Protected from rotation"
                : item.report
                  ? "Write verified"
                  : "Unverified file",
            )}
          </summary>
          <p>{item.name}</p>
          {item.recipient && (
            <p>
              {t("Recipient fingerprint")} · SHA-256 {item.recipient}
            </p>
          )}
          {item.verified_at && (
            <p>
              {t("Recipient verified on")} · {date(item.verified_at)}
            </p>
          )}
          {item.report && <BackupReport report={item.report} />}
        </details>
      ))}
      {status.truncated && (
        <p role="alert">
          {t("Showing the newest 64 copies and the protected copy.")}
        </p>
      )}
    </div>
  );
}
