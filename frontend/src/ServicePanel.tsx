import DraftForm from "./DraftForm";
import { useEffect, useState } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type Entry = {
  id: string;
  installed: boolean;
  enabled: string;
  active: boolean;
  failed: boolean;
  state: string;
  dependencies: string[];
  actions: string[];
  revision: string;
};
type Choice = { entry: Entry; action: string };
const actionNames: Record<string, string> = {
  start: "Start",
  stop: "Stop",
  restart: "Restart",
  enable: "Enable on boot",
  disable: "Disable on boot",
};
const errors: Record<string, string> = {
  service_auth_failed: "Check the administrator password.",
  service_busy: "Service operation in progress.",
  service_changed: "Service state changed. Select the operation again.",
  service_protected: "This service is protected.",
  service_rolled_back: "Operation failed. Previous state restored.",
  service_restore_failed:
    "Could not restore the service. Check its state before retrying.",
};
function failure(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 429) return "Too many attempts. Try again later.";
    if (err.code && errors[err.code]) return errors[err.code];
  }
  return "Service result unknown. Check the current state.";
}

export default function ServicePanel() {
  const api = useApi();
  const { t } = useLocale();
  const [entries, setEntries] = useState<Entry[]>();
  const [failed, setFailed] = useState(false);
  const [choice, choose] = useState<Choice>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [refresh, update] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    let timer: number;
    async function read() {
      try {
        const response = await requireOK(
          await api("/api/services", {
            signal: controller.signal,
            timeoutMs: 8000,
          }),
        );
        const data: Entry[] = await response.json();
        if (!Array.isArray(data) || !data.length) throw new Error();
        if (!controller.signal.aborted) {
          setEntries(data);
          setFailed(false);
        }
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      }
      if (!controller.signal.aborted) timer = window.setTimeout(read, 10000);
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, refresh]);
  async function apply(form: HTMLFormElement) {
    if (!choice || busy) return;
    const { entry, action } = choice;
    const password = new FormData(form).get("password");
    form.reset();
    setBusy(true);
    setMessage("");
    try {
      const response = await requireOK(
        await api("/api/services", {
          method: "POST",
          timeoutMs: 22000,
          ...jsonBody({
            id: entry.id,
            action,
            revision: entry.revision,
            confirm: true,
            password,
          }),
        }),
      );
      const actual: Entry = await response.json();
      if (actual.id !== entry.id || !actual.revision) throw new Error();
      setEntries((items) =>
        items?.map((item) => (item.id === actual.id ? actual : item)),
      );
      setMessage("Service state verified.");
    } catch (err) {
      setMessage(failure(err));
    } finally {
      setBusy(false);
      choose(undefined);
      update((n) => n + 1);
    }
  }
  return (
    <section
      className="probe-panel service-panel"
      aria-label={t("Service control")}
    >
      <h3>{t("Service control")}</h3>
      <p>
        {t(
          "Only the connectivity monitor can be changed here. Network and management services are protected.",
        )}
      </p>
      {failed ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !entries ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
      <div className="probe-grid">
        {entries?.map((entry) => {
          const unknown = failed || entry.state === "unavailable";
          const flag = (value: boolean) =>
            unknown ? t("Unavailable") : value ? t("Yes") : t("No");
          return (
            <article key={entry.id} data-service={entry.id}>
              <div className="dashboard-heading">
                <strong>
                  {entry.id === "monitor"
                    ? t("Connectivity monitor")
                    : entry.id}
                </strong>
                <b>{unknown ? t("Unavailable") : t(entry.state)}</b>
              </div>
              <dl>
                {[
                  [t("Installed"), flag(entry.installed)],
                  [t("On boot"), unknown ? t("Unavailable") : t(entry.enabled)],
                  [t("Active"), flag(entry.active)],
                  [t("Failed"), flag(entry.failed)],
                ].map(([key, v]) => (
                  <div key={key}>
                    <dt>{key}</dt>
                    <dd>{v}</dd>
                  </div>
                ))}
              </dl>
              {entry.dependencies.length > 0 && (
                <p>
                  {t("Related services")} · {entry.dependencies.join(", ")}
                </p>
              )}
              {!entry.actions.length ? (
                <small>{t("Read only")}</small>
              ) : (
                <div className="dashboard-actions">
                  {entry.actions.map((action) => (
                    <button
                      type="button"
                      disabled={busy || unknown}
                      key={action}
                      data-action={action}
                      onClick={() => {
                        choose({ entry, action });
                        setMessage("");
                      }}
                    >
                      {t(actionNames[action])}
                    </button>
                  ))}
                </div>
              )}
              {entry.id === "monitor" && message && (
                <p role="status">{t(message)}</p>
              )}
              {choice?.entry.id === entry.id && (
                <DraftForm
                  key={choice.action}
                  onSubmit={(e) => {
                    e.preventDefault();
                    void apply(e.currentTarget);
                  }}
                >
                  <h4>{t(actionNames[choice.action])}</h4>
                  <p>
                    {t(
                      choice.action === "disable" || choice.action === "enable"
                        ? "This changes the next boot only."
                        : choice.action === "start"
                          ? "Configured checks will resume."
                          : "Checks will pause. Saved history will remain available on disk.",
                    )}
                  </p>
                  <label>
                    {t("Administrator password")}
                    <input
                      type="password"
                      name="password"
                      autoComplete="current-password"
                      required
                      maxLength={1024}
                      disabled={busy}
                    />
                  </label>
                  <div className="dashboard-actions">
                    <button
                      className="primary-button"
                      type="submit"
                      disabled={
                        busy ||
                        unknown ||
                        entry.revision !== choice.entry.revision
                      }
                    >
                      {t("Confirm operation")}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => choose(undefined)}
                    >
                      {t("Cancel")}
                    </button>
                  </div>
                  {entry.revision !== choice.entry.revision && (
                    <p role="alert">
                      {t("Service state changed. Select the operation again.")}
                    </p>
                  )}
                </DraftForm>
              )}
            </article>
          );
        })}
      </div>
    </section>
  );
}
