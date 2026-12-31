import DialogNetworkLink from "./DialogNetworkLink";
import { BackupReport, type Report } from "./BackupReport";
import { useLocale } from "./locale";
import { jsonBody } from "./api";
import { useApi } from "./auth";
import { useId, useRef, useState, type FormEvent } from "react";

const components = {
  devices: "Device names, notes and offline thresholds",
  monitor: "Monitor configuration",
  network: "LAN DHCP address pool",
} as const;
type Component = keyof typeof components;
type Preview = {
  plan: string;
  created: string;
  version: number;
  bytes: number;
  entries: number;
  schema: number;
  report?: Report;
  differences: { component: Component; changes: number; available: boolean }[];
};

export default function RestoreBackup({
  onRestored,
}: {
  onRestored: (messages: string[]) => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [preview, setPreview] = useState<Preview>();
  const [selection, setSelection] = useState<Component[]>([]);
  const reset = () => {
    setPreview(undefined);
    setSelection([]);
  };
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
      const headers = new Headers();
      if (!encrypted) headers.set("Content-Type", "application/zip");
      if (preview) {
        headers.set("X-Restore-Plan", preview.plan);
        headers.set("X-Restore-Components", selection.join(","));
        headers.set("X-Restore-Confirm", "apply");
      }
      const response = await api(
        preview ? "/api/backup/restore" : "/api/backup/preview",
        {
          method: "POST",
          headers,
          body: encrypted ? payload : archive,
          timeoutMs: 150000,
        },
      );
      if (preview) reset();
      if (response.ok && !preview) {
        setPreview((await response.json()) as Preview);
        return;
      }
      if (response.status === 400) {
        setError(
          encrypted
            ? "Check the archive and decryption key."
            : "This backup failed ZIP, checksum, or SQLite validation.",
        );
      } else if (response.status === 409) {
        setError("Preview expired or configuration changed. Preview again.");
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
      <p>
        {t(
          "For device recovery, use a backup archive. Check its contents and prepare credentials separately. JSON and YAML only describe settings.",
        )}
      </p>
      <button
        ref={opener}
        type="button"
        className="refresh-button"
        onClick={() => dialog.current?.showModal()}
      >
        {t("Restore archive")}
      </button>
      <dialog
        ref={dialog}
        className="ui-dialog"
        aria-labelledby={titleId}
        onClose={() => {
          setError("");
          reset();
          setEncrypted(false);
          dialog.current?.querySelector("form")?.reset();
          opener.current?.focus();
        }}
        onCancel={(event) => {
          if (busy) event.preventDefault();
        }}
      >
        <h2 id={titleId}>{t("Restore archive")}</h2>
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
              disabled={busy}
              onChange={(e) => {
                reset();
                setError("");
                setEncrypted(
                  !!e.target.files?.[0]?.name.toLowerCase().endsWith(".age"),
                );
              }}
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
          {preview && (
            <section data-restore-preview>
              <h3>{t("Verified manifest")}</h3>
              <p>
                {new Date(preview.created).toLocaleString()} · ZIP v
                {preview.version} · SQLite v{preview.schema} · {preview.entries}{" "}
                {t("entries")} · {(preview.bytes / 1024).toFixed(1)} KiB
              </p>
              <p>
                {t(
                  "Only selected differences will be applied. Credentials, keys and certificates stay local.",
                )}
              </p>
              {preview.report && <BackupReport report={preview.report} />}
              {preview.differences.map(({ component, changes, available }) => (
                <label key={component}>
                  <input
                    type="checkbox"
                    name={component}
                    disabled={busy || !available}
                    checked={selection.includes(component)}
                    onChange={(e) =>
                      setSelection(
                        e.target.checked
                          ? [...selection, component]
                          : selection.filter((x) => x !== component),
                      )
                    }
                  />
                  {t(components[component])} · {changes} {t("differences")}{" "}
                  {!available && changes > 0 && t("Blocked by restore policy")}
                </label>
              ))}
              {selection.includes("network") && (
                <p role="alert">
                  {t(
                    "Authorize this plan at the local console before applying. Reboot under supervision.",
                  )}{" "}
                  <code style={{ overflowWrap: "anywhere" }}>
                    {preview.plan}
                  </code>
                </p>
              )}
              <p>{t("Re-enter the passwords within five minutes.")}</p>
              <label>
                <input type="checkbox" required disabled={busy} />
                {t("Apply selection and sign out all sessions")}
              </label>
              <button
                type="button"
                className="refresh-button"
                disabled={busy}
                onClick={reset}
              >
                {t("Discard preview")}
              </button>
            </section>
          )}
          <div className="dashboard-actions">
            <button
              className={preview ? "danger-button" : "refresh-button"}
              type="submit"
              disabled={busy || (!!preview && !selection.length)}
            >
              {t(
                busy
                  ? "Please wait…"
                  : preview
                    ? "Restore backup"
                    : "Preview changes",
              )}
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
        <DialogNetworkLink
          cancel={() => dialog.current?.close()}
          disabled={busy}
        />
      </dialog>
    </>
  );
}
