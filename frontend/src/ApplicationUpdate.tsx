import { useEffect, useRef } from "react";
import DraftForm from "./DraftForm";
import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { phases, working } from "./updateStatus";
import { useUpdateStatus, type UpdateSession } from "./useUpdateStatus";
import "./applicationUpdate.css";

export default function ApplicationUpdate({
  session,
}: {
  session: UpdateSession;
}) {
  const { t, language } = useLocale();
  const { view, sending, submit, refresh } = useUpdateStatus(session);
  const { status, running, error } = view;
  const leave = useUnsaved(false, "update");
  const section = useRef<HTMLElement>(null);
  const review = useRef<HTMLButtonElement>(null);
  const action = useRef<HTMLButtonElement>(null);
  const result = useRef<HTMLParagraphElement>(null);
  const busy = !!status && working(status.phase);
  const blocked =
    sending ||
    view.reading ||
    busy ||
    !status ||
    !!error ||
    status.phase === "recovery";
  const ready =
    !blocked && status?.phase === "ready" && running === status.current;
  const focusAfter = useRef(false);
  useEffect(() => {
    if (!view.reading && focusAfter.current) {
      if (
        document.activeElement === document.body ||
        document.activeElement === review.current ||
        document.activeElement === action.current
      )
        result.current?.focus();
      focusAfter.current = false;
    }
  }, [view.reading]);
  useEffect(() => {
    const reset = () => section.current?.querySelector("form")?.reset();
    window.addEventListener("pagehide", reset);
    return () => window.removeEventListener("pagehide", reset);
  }, []);
  const failed =
    status &&
    [
      "failed",
      "interrupted",
      "recovery",
      "expired",
      "source_error",
      "download_error",
      "verification_error",
    ].includes(status.phase);
  const phaseMessage = status && phases[status.phase];
  const text =
    error ||
    (sending ? "Submitting a single request…" : phaseMessage || "Loading…");
  return (
    <section
      className="status-card management-card update-panel"
      ref={section}
      data-update=""
      aria-labelledby="application-update-heading"
    >
      <header>
        <h2 id="application-update-heading">{t("Application updates")}</h2>
        <span>{t("Stable channel")}</span>
      </header>
      <p>
        {t(
          "Only newer stable releases from the project on GitHub can be installed here. RC builds require the installer.",
        )}
      </p>
      <div className="update-columns">
        <div className="update-box">
          <h3>{t("Running release")}</h3>
          <dl>
            <div>
              <dt>{t("Installed package")}</dt>
              <dd data-current>{status?.current ?? "—"}</dd>
            </div>
            <div>
              <dt>{t("Running API and agent")}</dt>
              <dd data-running>{running ?? "—"}</dd>
            </div>
            {status && status.changed > 0 && (
              <div>
                <dt>{t("Last change")}</dt>
                <dd>
                  {new Date(status.changed * 1000).toLocaleString(language)}
                </dd>
              </div>
            )}
          </dl>
          <button
            type="button"
            className="refresh-button"
            ref={review}
            data-update-refresh=""
            disabled={sending || view.reading}
            onClick={() =>
              leave("update", () => {
                focusAfter.current = true;
                refresh();
              })
            }
          >
            {t("Verify running version")}
          </button>
        </div>
        <div className="update-box">
          <h3>{t("Release on GitHub")}</h3>
          <p>
            {t(
              "Checking replaces the prepared package. Installation is always manual.",
            )}
          </p>
          <button
            type="button"
            className="refresh-button"
            ref={action}
            data-update-check=""
            disabled={blocked}
            onClick={() =>
              leave("update", () => {
                focusAfter.current = true;
                void submit();
              })
            }
          >
            {t("Check for updates")}
          </button>
          {status?.available && (
            <strong data-candidate>{status.available}</strong>
          )}
        </div>
      </div>
      <p
        ref={result}
        tabIndex={-1}
        data-result
        role={error || failed ? "alert" : "status"}
      >
        {t(text)}
      </p>
      {status?.phase === "recovery" && error && (
        <p role="alert">{t(phases.recovery)}</p>
      )}
      {busy && (
        <p>
          {t(
            "Closing this page will not cancel the router job. Only status reads are repeated.",
          )}
        </p>
      )}
      {status?.sha256 && status.commit && (
        <div className="update-box" data-package>
          <h3>{t("Package details")}</h3>
          {status.notes && <p>{status.notes}</p>}
          <dl>
            <div>
              <dt>Git</dt>
              <dd>{status.commit}</dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd>{status.sha256}</dd>
            </div>
          </dl>
        </div>
      )}
      {ready && (
        <DraftForm
          key={status.revision}
          draftScope="update"
          autoComplete="off"
          onSubmit={(event) => {
            event.preventDefault();
            focusAfter.current = true;
            void submit(event.currentTarget);
          }}
        >
          <fieldset className="update-box">
            <legend>
              {t("Install verified release")} {status.available}
            </legend>
            <p>
              {t(
                "Save a backup and verify SSH access first. The panel will stop briefly. Database migrations may prevent downgrades.",
              )}
            </p>
            <p>
              {t(
                "The router checks the one-hour limit and verifies the files again. Sign in again if the session expires.",
              )}
            </p>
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
              <input name="confirm" type="checkbox" required />
              {t("I confirm installation of this release")} {status.available}
            </label>
            <div className="update-actions">
              <button
                className="danger-button"
                type="submit"
                data-update-install=""
              >
                {t("Install verified release")}
              </button>
              <button className="refresh-button" type="reset">
                {t("Clear fields")}
              </button>
            </div>
          </fieldset>
        </DraftForm>
      )}
    </section>
  );
}
