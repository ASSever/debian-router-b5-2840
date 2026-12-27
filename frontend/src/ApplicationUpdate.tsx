import DraftForm from "./DraftForm";
import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";

type Status = {
  current: string;
  available?: string;
  phase: string;
  revision: string;
  sha256?: string;
  notes?: string;
  commit?: string;
  changed: number;
};
const path = "/api/system/update";
const messages: Record<string, string> = {
  idle: "No update check yet.",
  checking: "Checking GitHub Releases…",
  downloading: "Downloading release files…",
  verifying: "Checking signatures and compatibility…",
  current: "This release is up to date.",
  ready: "Signature and compatibility checks passed.",
  activating: "Installing. The panel will reconnect automatically.",
  installed: "Installation verified. Reload the page for the new interface.",
  recovery: "Recovery pending. Check the console before continuing.",
  interrupted:
    "Update interrupted. Confirm the running version before retrying.",
  expired: "Staged release expired. Check again.",
  failed: "Installation failed. Verify the running version.",
  source_error: "Release source unavailable or invalid.",
  download_error: "Could not download the complete release.",
  verification_error: "Release authenticity or compatibility check failed.",
};
const working = (phase?: string) =>
  ["checking", "downloading", "verifying", "activating"].includes(phase ?? "");

export default function ApplicationUpdate() {
  const api = useApi(),
    { t } = useLocale();
  const [data, setData] = useState<Status>();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");
  const [offline, setOffline] = useState(false);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    if (pending) return;
    const controller = new AbortController();
    let timer: number | undefined;
    const until = Date.now() + 17 * 60 * 1000;
    async function poll() {
      try {
        const response = await api(path, {
          signal: controller.signal,
          timeoutMs: 10000,
        });
        await requireOK(response);
        const status: Status = await response.json();
        if (controller.signal.aborted) return;
        setData(status);
        setOffline(false);
        if (!working(status.phase)) return;
      } catch {
        if (controller.signal.aborted) return;
        setOffline(true);
      }
      if (Date.now() < until)
        timer = window.setTimeout(() => void poll(), 3500);
    }
    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, pending, refresh]);
  async function submit(form?: HTMLFormElement) {
    if (!data || pending || offline || working(data.phase)) return;
    const fields = form ? new FormData(form) : null;
    const request = jsonBody({
      revision: data.revision,
      ...(fields
        ? {
            action: "install",
            password: fields.get("password"),
            confirm: fields.has("confirm"),
          }
        : { action: "check" }),
    });
    form?.reset();
    setPending(true);
    setMessage("");
    try {
      const r = await api(path, {
        method: "POST",
        ...request,
        timeoutMs: 18000,
      });
      if (!r.ok) {
        setMessage(
          r.status === 429
            ? "Please wait before retrying."
            : r.status === 403
              ? "Authentication failed."
              : r.status === 409
                ? "Update state changed. Review it again."
                : "Outcome unknown. Refresh before retrying.",
        );
        return;
      }
      setData(await r.json());
    } catch {
      setMessage("Outcome unknown. Refresh before retrying.");
    } finally {
      setPending(false);
    }
  }
  return (
    <section
      className="probe-panel"
      data-update=""
      aria-label={t("Application updates")}
      style={{ overflowWrap: "anywhere" }}
    >
      <h2>{t("Application updates")}</h2>
      <p>
        {t(
          "Installation is manual. Checking downloads a signed release from GitHub.",
        )}
      </p>
      <div role="status" aria-live="polite">
        {offline
          ? t("Panel unavailable. Reconnecting…")
          : data
            ? t(messages[data.phase] ?? "Unknown status")
            : t("Loading…")}
      </div>
      {message && <p role="alert">{t(message)}</p>}
      {data && (
        <>
          <p>
            {t("Running release")} <strong>{data.current}</strong>
          </p>
          {data.available && (
            <p>
              {t("Release on GitHub")} <strong>{data.available}</strong>
            </p>
          )}
          {data.changed > 0 && (
            <p>
              {t("Last change")}{" "}
              {new Date(data.changed * 1000).toLocaleString()}
            </p>
          )}
          {data.sha256 && (
            <details>
              <summary>{t("Signed release details")}</summary>
              <p>{data.notes}</p>
              <p>SHA-256 {data.sha256}</p>
              <p>Git {data.commit}</p>
            </details>
          )}
          <button
            type="button"
            disabled={
              pending ||
              offline ||
              working(data.phase) ||
              data.phase === "recovery"
            }
            data-update-check=""
            onClick={() => void submit()}
          >
            {t("Check for updates")}
          </button>
          {data.phase === "ready" && !offline && (
            <DraftForm
              key={data.revision}
              onSubmit={(e) => {
                e.preventDefault();
                void submit(e.currentTarget);
              }}
            >
              <fieldset disabled={pending}>
                <legend>
                  {t("Install verified release")} {data.available}
                </legend>
                <p>
                  {t(
                    "Save a backup and verify SSH access first. The panel will stop briefly. Database migrations may prevent downgrades.",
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
                  {t("I confirm this operation")}
                </label>
                <button type="submit" data-update-install="">
                  {t("Install verified release")}
                </button>
              </fieldset>
            </DraftForm>
          )}
        </>
      )}
      <button
        type="button"
        disabled={pending}
        onClick={() => setRefresh((x) => x + 1)}
      >
        {t("Refresh")}
      </button>
    </section>
  );
}
