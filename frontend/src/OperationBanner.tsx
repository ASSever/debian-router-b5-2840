import { useState } from "react";
import { useLocale } from "./locale";
import {
  finished,
  phaseText,
  trustedPanel,
  useOperation,
  type Operation,
} from "./configurationOperation";

const reasons: Record<string, string> = {
  expired: "The confirmation period expired.",
  cancelled: "An administrator requested rollback.",
  interrupted: "The operation was interrupted.",
  preparation_failed: "Preparation failed.",
  apply_failed: "The settings could not be applied.",
  verification_failed: "The router could not verify the settings.",
};

export default function OperationBanner({
  op,
  current,
  seconds,
  historical = false,
}: {
  op: Operation;
  current: boolean;
  seconds: number;
  historical?: boolean;
}) {
  const { t } = useLocale();
  const operation = useOperation();
  const [checked, setChecked] = useState(false);
  const [password, setPassword] = useState("");
  const waiting = op.stage === "waiting";
  const canAct = current && seconds > 0 && waiting;
  const canConfirm = op.verified && !!op.proof;
  const valid =
    password.length > 0 && new TextEncoder().encode(password).length <= 1024;
  function decide(action: "confirm" | "cancel") {
    if (
      !canAct ||
      !valid ||
      (action === "confirm" && (!checked || !canConfirm))
    )
      return;
    if (operation?.submit({ action, operation: op }, password)) {
      setPassword("");
      setChecked(false);
    }
  }
  return (
    <div className="file-decision" data-final={finished(op)}>
      <p className="file-identity">
        <strong>
          {t(historical ? "Saved operation" : "Latest operation")}
        </strong>
        <span>
          {t("Server revision")} · {op.revision}
        </span>
        <code>{op.id}</code>
      </p>
      {!current && !historical && (
        <p>{t("The displayed data may be out of date.")}</p>
      )}
      {(current || historical) && (
        <p role="status">
          {t(phaseText[op.stage])}{" "}
          {op.reason &&
            Object.hasOwn(reasons, op.reason) &&
            t(reasons[op.reason])}
        </p>
      )}
      {!historical && !finished(op) && (
        <>
          {waiting && (
            <>
              <p>
                {t("LAN gateway")} · <bdi>{op.gateway}</bdi> ·{" "}
                {t("Gateway after rollback")} · <bdi>{op.previous_gateway}</bdi>
              </p>
              {current &&
                (seconds > 0 ? (
                  <p>
                    {t("Automatic rollback in")}{" "}
                    <strong role="timer">
                      {Math.floor(seconds / 60)}:
                      {String(seconds % 60).padStart(2, "0")}
                    </strong>{" "}
                    · <time dateTime={op.deadline}>{op.deadline}</time>
                  </p>
                ) : (
                  <p role="status">
                    {t(
                      "The confirmation deadline passed. Waiting for the router to report the outcome.",
                    )}
                  </p>
                ))}
            </>
          )}
          <p>
            {t(
              "Renew the lease if the address changed. Check DNS and the certificate, then sign in again over LAN.",
            )}{" "}
            <a href={trustedPanel} target="_blank" rel="noopener noreferrer">
              {t("Open the trusted panel")}
            </a>
          </p>
          <p>
            {t(
              "If access fails, use the independent connection to cancel or wait for rollback. Reconnect at the previous gateway and check the result.",
            )}
          </p>
          {waiting && (
            <div className="file-controls">
              {!canConfirm && (
                <p>
                  {t(
                    "Confirmation requires a verified new LAN connection. You can still cancel.",
                  )}
                </p>
              )}
              <label>
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={!canAct || !canConfirm}
                  onChange={(e) => setChecked(e.target.checked)}
                />
                {t(
                  "I checked access, DHCP, DNS and permitted and blocked traffic.",
                )}
              </label>
              <label>
                {t("Password for this decision")}
                <input
                  type="password"
                  autoComplete="off"
                  disabled={!canAct}
                  value={password}
                  maxLength={1024}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </label>
              <div className="dashboard-actions">
                <button
                  className="primary-button"
                  type="button"
                  disabled={!canAct || !valid || !canConfirm || !checked}
                  onClick={() => decide("confirm")}
                >
                  {t("Confirm file settings")}
                </button>
                <button
                  className="danger-button"
                  type="button"
                  disabled={!canAct || !valid}
                  onClick={() => decide("cancel")}
                >
                  {t("Cancel and restore settings")}
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
