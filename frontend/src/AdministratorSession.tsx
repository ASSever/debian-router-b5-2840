import { useLocale, type Message } from "./locale";
import { createPortal } from "react-dom";
import { useRef, useState, type FormEvent } from "react";

import { ApiError } from "./api";
import { useAuth } from "./auth";

function message(error: unknown): Message {
  if (error instanceof ApiError) {
    if (error.kind === "unavailable")
      return "Authentication is unavailable. Try again.";
    if (error.kind === "rate-limited") {
      return error.retryAfterSeconds
        ? {
            text: "Too many attempts. Try again in {seconds} seconds.",
            values: { seconds: error.retryAfterSeconds },
          }
        : "Too many attempts. Try again later.";
    }
    if (error.code === "invalid_credentials")
      return "The administrator password is incorrect.";
    if (error.code === "invalid_new_password")
      return "Choose a different password that meets the length requirements.";
    if (error.kind === "unauthorized")
      return "The administrator session has ended. Check your session.";
  }
  return "The authentication request could not be completed. Try again.";
}

export default function AdministratorSession({
  onSignedIn,
  toolbar,
}: {
  onSignedIn?: () => void;
  toolbar?: HTMLDivElement | null;
}) {
  const { t, message: localize } = useLocale();
  const { access, busy, refresh, signIn, changePassword, signOut, sessionKey } =
    useAuth();
  const currentPassword = useRef<HTMLInputElement>(null);
  const [feedback, setFeedback] = useState("");
  const [error, setError] = useState<{ key: number; text: Message }>();
  const [editKey, setEditKey] = useState<number>();
  const editing = access === "signed-in" && editKey === sessionKey;
  const changing = access === "must-change" || editing;

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const input = new FormData(form);
    form.reset();
    setFeedback("");
    setError(undefined);
    try {
      const password = String(input.get("password") ?? "");
      if (changing) {
        await changePassword(password, String(input.get("replacement") ?? ""));
        setFeedback("Password updated. Sign in again with the new password.");
      } else {
        await signIn(password);
        onSignedIn?.();
      }
    } catch (reason) {
      setError({ key: sessionKey, text: message(reason) });
    }
  };

  const logout = async () => {
    setFeedback("");
    setError(undefined);
    try {
      await signOut();
    } catch (reason) {
      setError({ key: sessionKey, text: message(reason) });
    }
  };

  const actions = access === "signed-in" && !editing && (
    <div className="dashboard-actions">
      <button
        type="button"
        className="refresh-button"
        onClick={() => {
          setEditKey(sessionKey);
          requestAnimationFrame(() => currentPassword.current?.focus());
        }}
        disabled={busy}
      >
        {t("Change password")}
      </button>
      <button
        type="button"
        className="refresh-button"
        onClick={() => void logout()}
        disabled={busy}
      >
        {t("Sign out")}
      </button>
    </div>
  );
  return (
    <section
      hidden={!!toolbar && !!actions && error?.key !== sessionKey}
      className="status-card management-card"
      aria-labelledby="administrator-title"
    >
      <h2 id="administrator-title">{t("Administrator session")}</h2>
      {access === "checking" && (
        <p aria-live="polite">{t("Checking administrator session…")}</p>
      )}
      {access === "unavailable" && (
        <div>
          <p role="alert">{t("Unable to check the administrator session.")}</p>
          <button type="button" className="refresh-button" onClick={refresh}>
            {t("Check session")}
          </button>
        </div>
      )}
      {toolbar && actions ? createPortal(actions, toolbar) : actions}
      {(access === "signed-out" || changing) && (
        <form
          key={access}
          className="dashboard-login"
          onSubmit={(event) => void submit(event)}
        >
          {access === "must-change" && (
            <p id="first-password-help">
              {t(
                "Enter the temporary password again and choose a different password (12–1024 bytes). Then sign in with the new password.",
              )}
            </p>
          )}
          <label>
            {changing
              ? t("Current administrator password")
              : t("Administrator password")}
            <input
              required
              ref={currentPassword}
              name="password"
              type="password"
              autoComplete="current-password"
              aria-describedby={
                access === "must-change" ? "first-password-help" : undefined
              }
            />
          </label>
          {changing && (
            <label>
              {t("New password")}
              <input
                required
                name="replacement"
                type="password"
                autoComplete="new-password"
              />
            </label>
          )}
          <button type="submit" className="refresh-button" disabled={busy}>
            {changing ? t("Change password") : t("Sign in")}
          </button>
          {access === "must-change" && (
            <button
              type="button"
              className="refresh-button"
              onClick={() => void logout()}
              disabled={busy}
            >
              {t("Sign out")}
            </button>
          )}
          {editing && (
            <button
              type="button"
              className="refresh-button"
              onClick={() => {
                setEditKey(undefined);
                setError(undefined);
              }}
              disabled={busy}
            >
              {t("Cancel")}
            </button>
          )}
        </form>
      )}
      {feedback && access === "signed-out" && (
        <p role="status">{t(feedback)}</p>
      )}
      {error?.key === sessionKey && <p role="alert">{localize(error.text)}</p>}
    </section>
  );
}
