import { useState } from "react";
import { useLocale } from "./locale";
import { useOperation } from "./configurationOperation";
import type { Format, Outcome, Row } from "./configurationFile";
import { useNetworkTransaction } from "./networkTransaction";
import { useUnsaved } from "./drafts";

function serviceLoss(row: Row) {
  if (row.owner === "units" || row.risk.includes("startup")) return true;
  if (row.path.startsWith("sections.services.") || row.restart.length > 0) {
    if (
      row.action === "delete" ||
      row.after === false ||
      row.after === "disabled"
    )
      return true;
    if (row.after && typeof row.after === "object") {
      const next = row.after as { mode?: unknown; enabled?: unknown };
      return next.mode === "disabled" || next.enabled === false;
    }
  }
  return false;
}

export default function ApplySettings({
  review,
  file,
  format,
  clear,
}: {
  review: Extract<Outcome, { kind: "review" }>;
  file: File;
  format: Format;
  clear: () => void;
}) {
  const { t } = useLocale();
  const operation = useOperation();
  const network = useNetworkTransaction();
  const [password, setPassword] = useState("");
  const [accepted, setAccepted] = useState(false);
  useUnsaved(accepted || password.length > 0, "fileApproval");
  const { plan, readiness, expires } = review;
  if (!plan.rows.length) return null;
  const removed = plan.rows.filter((r) => r.action === "delete");
  const lost = plan.rows.filter(serviceLoss);
  const ready = !review.replaced && readiness === "ready";
  const enabled = ready && operation?.ready && !network.blocked;
  const valid =
    enabled &&
    accepted &&
    password.length > 0 &&
    new TextEncoder().encode(password).length <= 1024;
  function submit() {
    if (!valid || !operation) return;
    if (
      operation.submit(
        { action: "apply", file, format, receipt: plan.receipt, expires },
        password,
      )
    )
      clear();
  }
  return (
    <>
      {removed.length > 0 && (
        <div className="settings-risk">
          <h4>{t("Items to remove")}</h4>
          <ul>
            {removed.map((r) => (
              <li key={r.number}>
                <code>{r.path}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      {lost.length > 0 && (
        <div className="settings-risk">
          <h4>{t("Services that may stop or lose automatic startup")}</h4>
          <ul>
            {lost.map((r) => (
              <li key={r.number}>
                <code>{r.path}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      {!ready ? (
        <p className="settings-risk">
          {t(
            readiness === "unsupported"
              ? "The router cannot apply this plan. Check service dependencies and independent access."
              : "Recheck the comparison before applying these changes.",
          )}
        </p>
      ) : (
        <div className="file-controls" data-file-approval="">
          <h4>{t("Apply this comparison")}</h4>
          <p>
            {t(
              "Save the current export and keep independent access. You have up to 120 seconds to verify and confirm. Without confirmation the router restores the previous settings.",
            )}
          </p>
          {plan.new_address && (
            <p className="settings-risk">
              {t(
                "Prepare the new LAN connection and check the certificate before sending.",
              )}{" "}
              <bdi>{plan.new_address}</bdi>
            </p>
          )}
          {!enabled && (
            <p role="status">
              {t("Check the operation and network status before applying.")}
            </p>
          )}
          <label>
            <input
              type="checkbox"
              checked={accepted}
              disabled={!enabled}
              onChange={(e) => setAccepted(e.target.checked)}
            />
            {t(
              "I reviewed all changes, including removals and possible interruptions.",
            )}
          </label>
          <label>
            {t("Password to apply the file")}
            <input
              type="password"
              autoComplete="off"
              disabled={!enabled}
              maxLength={1024}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <button
            type="button"
            className="primary-button"
            disabled={!valid}
            onClick={submit}
          >
            {t("Apply settings file")}
          </button>
          <button
            type="button"
            className="refresh-button"
            disabled={!accepted && !password}
            onClick={() => {
              setAccepted(false);
              setPassword("");
            }}
          >
            {t("Reset form")}
          </button>
        </div>
      )}
    </>
  );
}
