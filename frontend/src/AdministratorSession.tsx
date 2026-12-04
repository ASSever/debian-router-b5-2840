import { useState, type FormEvent } from "react";

import { ApiError } from "./api";
import { useAuth } from "./auth";

function message(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.kind === "unavailable")
      return "Authentication is unavailable. Try again.";
    if (error.kind === "rate-limited") {
      return error.retryAfterSeconds
        ? `Too many attempts. Try again in ${error.retryAfterSeconds} seconds.`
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

export default function AdministratorSession() {
  const { access, busy, refresh, signIn, changePassword, signOut, sessionKey } =
    useAuth();
  const [feedback, setFeedback] = useState("");
  const [error, setError] = useState<{ key: number; text: string }>();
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

  return (
    <section className="status-card" aria-labelledby="administrator-title">
      <h2 id="administrator-title">Administrator session</h2>
      {access === "checking" && (
        <p aria-live="polite">Checking administrator session…</p>
      )}
      {access === "unavailable" && (
        <div>
          <p role="alert">Unable to check the administrator session.</p>
          <button type="button" className="refresh-button" onClick={refresh}>
            Check session
          </button>
        </div>
      )}
      {access === "signed-in" && !editing && (
        <div className="dashboard-actions">
          <button
            type="button"
            className="refresh-button"
            onClick={() => setEditKey(sessionKey)}
            disabled={busy}
          >
            Change password
          </button>
          <button
            type="button"
            className="refresh-button"
            onClick={() => void logout()}
            disabled={busy}
          >
            Sign out
          </button>
        </div>
      )}
      {(access === "signed-out" || changing) && (
        <form
          key={access}
          className="dashboard-login"
          onSubmit={(event) => void submit(event)}
        >
          <label>
            {changing
              ? "Current administrator password"
              : "Administrator password"}
            <input
              required
              name="password"
              type="password"
              autoComplete="current-password"
            />
          </label>
          {changing && (
            <label>
              New password
              <input
                required
                name="replacement"
                type="password"
                autoComplete="new-password"
              />
            </label>
          )}
          <button type="submit" className="refresh-button" disabled={busy}>
            {changing ? "Change password" : "Sign in"}
          </button>
          {access === "must-change" && (
            <button
              type="button"
              className="refresh-button"
              onClick={() => void logout()}
              disabled={busy}
            >
              Sign out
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
              Cancel
            </button>
          )}
        </form>
      )}
      {feedback && access === "signed-out" && <p role="status">{feedback}</p>}
      {error?.key === sessionKey && <p role="alert">{error.text}</p>}
    </section>
  );
}
