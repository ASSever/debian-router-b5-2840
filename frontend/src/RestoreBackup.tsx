import { useLocale } from "./locale";
import { jsonBody } from "./api";
import { useApi } from "./auth";
import { useId, useRef, useState, type FormEvent } from "react";

export default function RestoreBackup({
  onRestored,
}: {
  onRestored: (messages: string[]) => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [encrypted, setEncrypted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const titleId = useId();

  const restore = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const archive = new FormData(event.currentTarget).get("archive");
    if (!(archive instanceof File) || archive.size === 0) return;
    if (archive.size > 32 * 1024 * 1024 + (encrypted ? 131072 : 0)) {
      setError("The ZIP exceeds 32 MiB.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const payload = new FormData();
      if (encrypted) {
        const key =
          event.currentTarget.querySelector<HTMLInputElement>(
            "input[name=key]",
          )!;
        payload.append("key", key.value);
        key.value = "";
        payload.append("archive", archive);
      }
      const input = event.currentTarget.querySelector<HTMLInputElement>(
        "input[name=password]",
      )!;
      const body = jsonBody({ action: "restore", password: input.value });
      input.value = "";
      const grant = await api("/api/auth/archive-permit", {
        method: "POST",
        ...body,
      });
      if (!grant.ok) {
        setError("Operation denied. Check the password and refresh.");
        return;
      }
      const response = await api("/api/backup/restore", {
        method: "POST",
        ...(encrypted
          ? { body: payload }
          : { headers: { "Content-Type": "application/zip" }, body: archive }),
        timeoutMs: 150_000,
      });
      if (response.status === 400) {
        setError(
          encrypted
            ? "Check the archive and decryption key."
            : "This backup failed ZIP, checksum, or SQLite validation.",
        );
      } else if (response.status === 409) {
        setError("Another change is in progress. Wait for it to finish.");
      } else if (response.status === 401 || response.status === 403) {
        setError("Sign in as administrator before restoring a backup.");
      } else if (!response.ok) {
        setError(
          "The restore did not finish. Check the router before retrying.",
        );
      } else {
        const result: { network?: boolean } = await response.json();
        onRestored(
          response.status === 202
            ? [
                "Settings were saved. The server will finish recovery when the API restarts.",
              ]
            : [
                "Backup restored. Sign in with the current administrator password.",
                ...(result.network
                  ? [
                      "Network changes take effect after a locally supervised reboot.",
                    ]
                  : []),
              ],
        );
      }
    } catch {
      setError(
        "The connection was interrupted. Check the router before retrying.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <button
        ref={opener}
        type="button"
        className="refresh-button"
        onClick={() => dialog.current?.showModal()}
      >
        {t("Restore from backup")}
      </button>
      <dialog
        ref={dialog}
        className="ui-dialog"
        aria-labelledby={titleId}
        onClose={() => {
          setError("");
          setEncrypted(false);
          dialog.current?.querySelector("form")?.reset();
          opener.current?.focus();
        }}
        onCancel={(event) => {
          if (busy) event.preventDefault();
        }}
      >
        <h2 id={titleId}>{t("Restore from backup")}</h2>
        <form
          className="dashboard-login"
          onSubmit={(event) => void restore(event)}
        >
          <p>
            {t(
              "Files are restored on disk. Running services load them at their next start.",
            )}
          </p>
          <label>
            {t("Administrator password")}
            <input
              name="password"
              required
              type="password"
              autoComplete="current-password"
            />
          </label>
          <label>
            {t("Backup ZIP")} / age
            <input
              type="file"
              name="archive"
              accept=".zip,.age,application/zip"
              onChange={(e) =>
                setEncrypted(
                  !!e.target.files?.[0]?.name.toLowerCase().endsWith(".age"),
                )
              }
              required
            />
          </label>
          <label>
            {encrypted && (
              <>
                {t("Backup passphrase or age identity")}
                <input type="password" name="key" required autoComplete="off" />
              </>
            )}
          </label>
          <label>
            <input type="checkbox" required />
            {t("Replace settings and sign out all sessions")}
          </label>
          <div className="dashboard-actions">
            <button className="danger-button" type="submit" disabled={busy}>
              {t(busy ? "Restoring…" : "Restore backup")}
            </button>
            <button
              className="refresh-button"
              type="button"
              disabled={busy}
              onClick={() => dialog.current?.close()}
            >
              {t("Cancel")}
            </button>
          </div>
          {error && <p role="alert">{t(error)}</p>}
        </form>
      </dialog>
    </>
  );
}
