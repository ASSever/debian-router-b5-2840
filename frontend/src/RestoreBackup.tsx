import DialogNetworkLink from "./DialogNetworkLink";
import { BackupReport } from "./BackupReport";
import {
  allowed,
  components,
  validPreview,
  validReceipt,
  type Component,
  type Preview,
} from "./backupArchive";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";

type Check = { preview: Preview; file: File; deadline: number };
const expired = "Preview expired or configuration changed. Preview again.";

export default function RestoreBackup({
  onRestored,
  locked,
}: {
  onRestored: (messages: string[]) => void;
  locked: boolean;
}) {
  const { t, language } = useLocale(),
    api = useApi();
  const [check, setCheck] = useState<Check>();
  const [selection, setSelection] = useState<Component[]>([]);
  const [confirmed, confirm] = useState(false);
  const [encrypted, setEncrypted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const preview = check?.preview;
  const dialog = useRef<HTMLDialogElement>(null),
    opener = useRef<HTMLButtonElement>(null);
  const password = useRef<HTMLInputElement>(null),
    key = useRef<HTMLInputElement>(null);
  const result = useRef<HTMLElement>(null);
  const job = useRef<AbortController | null>(null);
  const titleId = useId();
  const clearApproval = useCallback(() => {
    confirm(false);
    if (password.current) password.current.value = "";
    if (key.current) key.current.value = "";
  }, []);
  const reset = useCallback(() => {
    clearApproval();
    setCheck(undefined);
    setSelection([]);
  }, [clearApproval]);
  useLayoutEffect(() => {
    const clear = () => {
      job.current?.abort();
      dialog.current?.close();
      reset();
    };
    window.addEventListener("pagehide", clear);
    return () => {
      window.removeEventListener("pagehide", clear);
      job.current?.abort();
    };
  }, [reset]);
  useEffect(() => {
    if (!check) return;
    result.current?.focus();
    const timer = window.setTimeout(
      () => {
        if (!job.current) {
          reset();
          setError(expired);
        }
      },
      Math.max(0, check.deadline - performance.now()),
    );
    return () => window.clearTimeout(timer);
  }, [check, reset]);
  async function restore(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (locked || job.current || busy) return;
    const archive = event.currentTarget.querySelector<HTMLInputElement>(
      "input[name=archive]",
    )?.files?.[0];
    const secret = password.current?.value ?? "";
    const phrase = key.current?.value ?? "";
    clearApproval();
    setError("");
    if (!archive?.size) {
      setError("Select a non-empty backup file.");
      return;
    }
    if (archive.size > 32 * 1024 * 1024 + (encrypted ? 131072 : 0)) {
      setError("The ZIP exceeds 32 MiB.");
      return;
    }
    if (
      check &&
      (check.file !== archive ||
        performance.now() >= check.deadline ||
        !confirmed ||
        !selection.length ||
        !selection.every((name) =>
          preview?.differences.some(
            (d) => d.component === name && d.available && d.changes > 0,
          ),
        ))
    ) {
      reset();
      setError(expired);
      return;
    }
    const controller = new AbortController();
    job.current = controller;
    const { signal } = controller;
    setBusy(true);
    try {
      if (!(await allowed(api, "restore", secret, signal))) {
        if (check) reset();
        setError("Operation denied. Check the password and refresh.");
        return;
      }
      if (check && performance.now() >= check.deadline) {
        reset();
        setError(expired);
        return;
      }
      const headers = new Headers();
      const payload = new FormData();
      if (encrypted) {
        payload.append("key", phrase);
        payload.append("archive", archive);
      } else headers.set("Content-Type", "application/zip");
      if (preview) {
        headers.set("X-Restore-Plan", preview.plan);
        headers.set("X-Restore-Components", selection.join(","));
        headers.set("X-Restore-Confirm", "apply");
      }
      // Anchor the local limit before upload. The server independently checks its ticket.
      const deadline = performance.now() + 300000;
      const response = await api(
        preview ? "/api/backup/restore" : "/api/backup/preview",
        {
          method: "POST",
          headers,
          body: encrypted ? payload : archive,
          signal,
          timeoutMs: 150000,
        },
      );
      signal.throwIfAborted();
      if (check) reset();
      if (response.status === 400) {
        setError(
          encrypted
            ? "Check the archive and decryption key."
            : "This backup failed ZIP, checksum, or SQLite validation.",
        );
      } else if (response.status === 409) {
        setError(expired);
      } else if (response.status === 401 || response.status === 403) {
        setError("Sign in as administrator before restoring a backup.");
      } else if (!response.ok) {
        setError(
          preview
            ? "The restore did not finish. Check the router before retrying."
            : "Could not verify the archive. Check the file and try again.",
        );
      } else {
        const data: unknown = await response.json();
        signal.throwIfAborted();
        if (!preview) {
          if (response.status !== 200 || !validPreview(data, encrypted)) {
            setError(
              "Could not verify the archive. Check the file and try again.",
            );
            return;
          }
          if (performance.now() >= deadline) {
            setError(expired);
            return;
          }
          setCheck({ preview: data, file: archive, deadline });
          return;
        }
        if (!validReceipt(data, response.status, selection)) {
          setError(
            "The restore result is unknown. Check the router and preview again before retrying.",
          );
          return;
        }
        onRestored([
          response.status === 202
            ? "Settings were saved. The server will finish recovery when the API restarts."
            : "Backup restored. Sign in with the current administrator password.",
          ...(selection.includes("network")
            ? ["Network changes take effect after a locally supervised reboot."]
            : []),
        ]);
      }
    } catch {
      if (!signal.aborted) {
        reset();
        setError(
          preview
            ? "The restore result is unknown. Check the router and preview again before retrying."
            : "The connection was interrupted. Check the router before retrying.",
        );
      }
    } finally {
      job.current = null;
      setBusy(false);
    }
  }
  return (
    <section className="backup-pane" data-recovery>
      <h3>{t("Check an archive and select changes")}</h3>
      <p>
        {t(
          "A preview checks the archive without applying it. Applying requires a new authorization and ends all sessions.",
        )}
      </p>
      <button
        ref={opener}
        className="refresh-button"
        type="button"
        disabled={locked}
        onClick={() => dialog.current?.showModal()}
      >
        {t("Restore archive")}
      </button>
      <dialog
        ref={dialog}
        className="ui-dialog archive-dialog"
        aria-labelledby={titleId}
        onClose={() => {
          reset();
          setError("");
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
          aria-busy={busy}
        >
          <p>
            {t(
              "Files are restored on disk. Running services load them at their next start.",
            )}
          </p>
          <label>
            {t("Backup ZIP")} / age
            <input
              type="file"
              name="archive"
              accept=".zip,.age,application/zip"
              disabled={busy}
              required
              onChange={(event) => {
                reset();
                setError("");
                setEncrypted(
                  !!event.target.files?.[0]?.name
                    .toLowerCase()
                    .endsWith(".age"),
                );
              }}
            />
          </label>
          {preview && (
            <section data-restore-preview tabIndex={-1} ref={result}>
              <h3>{t("Verified manifest")}</h3>
              <p>
                {new Date(preview.created).toLocaleString(language)} · ZIP v
                {preview.version} · SQLite v{preview.schema} · {preview.entries}{" "}
                {t("entries")} · {(preview.bytes / 1024).toFixed(1)} KiB
              </p>
              <BackupReport report={preview.report} />
              <p>
                {t(
                  "Only selected differences will be applied. Credentials, keys and certificates stay local.",
                )}
              </p>
              {preview.differences.map(({ component, changes, available }) => (
                <label key={component}>
                  <input
                    type="checkbox"
                    name={component}
                    disabled={busy || !available || !changes}
                    checked={selection.includes(component)}
                    onChange={(e) => {
                      clearApproval();
                      setSelection(
                        e.target.checked
                          ? [...selection, component]
                          : selection.filter((x) => x !== component),
                      );
                    }}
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
                  <code>{preview.plan}</code>
                </p>
              )}
              {preview.differences.some((d) => d.available && d.changes > 0) ? (
                <p>{t("Re-enter the passwords within five minutes.")}</p>
              ) : (
                <p role="status">
                  {t("No changes are available for this archive.")}
                </p>
              )}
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
          {encrypted && (
            <label>
              {t("Backup passphrase or age identity")}
              <input
                type="password"
                ref={key}
                name="key"
                required
                disabled={busy}
                autoComplete="off"
              />
            </label>
          )}
          <label>
            {t("Administrator password")}
            <input
              name="password"
              required
              type="password"
              ref={password}
              autoComplete="current-password"
              disabled={busy}
            />
          </label>
          {preview && (
            <label>
              <input
                type="checkbox"
                name="confirm"
                required
                disabled={busy || !selection.length}
                checked={confirmed}
                onChange={(e) => confirm(e.target.checked)}
              />
              {t("Apply selection and sign out all sessions")}
            </label>
          )}
          {error && <p role="alert">{t(error)}</p>}
          <div className="dashboard-actions">
            <button
              className={preview ? "danger-button" : "refresh-button"}
              type="submit"
              disabled={
                busy || (!!preview && (!selection.length || !confirmed))
              }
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
        </form>
        <DialogNetworkLink
          cancel={() => dialog.current?.close()}
          disabled={busy}
        />
      </dialog>
    </section>
  );
}
