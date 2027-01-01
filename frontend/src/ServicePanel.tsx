import DraftForm from "./DraftForm";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { sections } from "./sections";
import {
  allowed,
  accepted,
  actionNames,
  knownService,
  monitorUnit,
  registry,
  type Entry,
  type Choice,
} from "./serviceRegistry";
import "./serviceRegistry.css";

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
    if (err.code && Object.hasOwn(errors, err.code)) return errors[err.code];
  }
  return "Service result unknown. Check the current state.";
}

const endpoint = "/api/services";
const changed = "Service state changed. Select the operation again.";

export default function ServicePanel({
  workstation = false,
}: {
  workstation?: boolean;
}) {
  const api = useApi();
  const { t, language } = useLocale();
  const [entries, setEntries] = useState<Entry[]>();
  const [failed, setFailed] = useState(false);
  const [choice, choose] = useState<Choice>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [refresh, update] = useState(0);
  const [received, setReceived] = useState<Date>();
  const [query, filter] = useState("");
  const expected = useRef<Entry | null>(null);
  const verified = useRef<string | undefined>(undefined);
  const sending = useRef(false);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const passwordField = useRef<HTMLInputElement | null>(null);
  const monitor = entries?.find((x) => x.id === "monitor");
  const conflict =
    choice &&
    (!monitor ||
      monitor.revision !== choice.entry.revision ||
      !allowed(monitor).includes(choice.action));
  useEffect(() => {
    if (conflict) passwordField.current?.form?.reset();
  }, [conflict]);
  useEffect(() => {
    if (choice) passwordField.current?.focus();
    else if (trigger.current) {
      trigger.current.focus();
      trigger.current = null;
    }
  }, [choice]);

  useEffect(() => {
    if (busy) return;
    const controller = new AbortController();
    let timer: number;
    async function read() {
      try {
        const response = await requireOK(
          await api(endpoint, { signal: controller.signal, timeoutMs: 8000 }),
        );
        const data = registry(await response.json());
        if (controller.signal.aborted || sending.current) return;
        const current = data.find((x) => x.id === "monitor");
        if (expected.current) {
          const after = expected.current;
          const matches =
            current?.revision === after.revision &&
            current.state === after.state &&
            current.enabled === after.enabled;
          verified.current = matches ? after.revision : undefined;
          setMessage(matches ? "Service state verified." : changed);
          expected.current = null;
        } else if (verified.current && current?.revision !== verified.current) {
          verified.current = undefined;
          setMessage("Service state changed since the last action.");
        }
        setEntries(data);
        setReceived(new Date());
        setFailed(false);
      } catch {
        if (controller.signal.aborted || sending.current) return;
        setFailed(true);
        if (expected.current || verified.current) {
          verified.current = undefined;
          expected.current = null;
          setMessage("Service result unknown. Check the current state.");
        }
      }
      setChecking(false);
      timer = window.setTimeout(read, 10000);
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, busy, refresh]);

  async function apply(form: HTMLFormElement) {
    if (!choice || busy || checking || failed || conflict || sending.current)
      return;
    const { entry, action } = choice;
    const password = new FormData(form).get("password");
    form.reset();
    sending.current = true;
    setBusy(true);
    setMessage("");
    try {
      const response = await requireOK(
        await api(endpoint, {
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
      expected.current = accepted(await response.json(), choice);
    } catch (err) {
      setMessage(failure(err));
    } finally {
      sending.current = false;
      setChecking(true);
      setBusy(false);
      choose(undefined);
      update((n) => n + 1);
    }
  }

  const label = (entry: Entry) =>
    entry.id === "monitor" ? t("Connectivity monitor") : entry.id;
  const cells = (entry: Entry) => {
    const unknown = failed || entry.state === "unavailable";
    const flag = (value: boolean) =>
      unknown ? t("Unavailable") : value ? t("Yes") : t("No");
    return [
      [t("Status"), unknown ? t("Unavailable") : t(entry.state)],
      [t("Installed"), flag(entry.installed)],
      [t("On boot"), unknown ? t("Unavailable") : t(entry.enabled)],
      [t("Active"), flag(entry.active)],
      [t("Failed"), flag(entry.failed)],
    ];
  };
  const controls = (entry: Entry) => {
    const actions = allowed(entry);
    return actions.length ? (
      <div className="dashboard-actions">
        {actions.map((action) => (
          <button
            type="button"
            disabled={busy || checking || failed || !!choice}
            key={action}
            data-action={action}
            onClick={(event) => {
              verified.current = undefined;
              trigger.current = event.currentTarget;
              choose({ entry, action });
              setMessage("");
            }}
          >
            {t(actionNames[action])}
          </button>
        ))}
      </div>
    ) : (
      <small>{t("Read only")}</small>
    );
  };
  const visible = entries?.filter(
    (e) =>
      !workstation ||
      [e.id, label(e), ...e.dependencies]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  return (
    <section
      className="probe-panel service-panel"
      aria-label={t("Service control")}
    >
      <div className="dashboard-heading">
        <h3>{t("Service control")}</h3>
        <button
          type="button"
          className="refresh-button"
          data-services-refresh=""
          disabled={busy || checking}
          onClick={() => {
            setChecking(true);
            update((n) => n + 1);
          }}
        >
          {t("Refresh services")}
        </button>
      </div>
      <p>
        {t(
          "Only the connectivity monitor can be changed here. Network and management services are protected.",
        )}
      </p>
      {received && (
        <p className="received-at">
          {t("Last service reading")} ·{" "}
          <time dateTime={received.toISOString()}>
            {received.toLocaleString(language)}
          </time>
        </p>
      )}
      {failed ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !entries || checking ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
      {busy && <p role="status">{t("Applying service operation…")}</p>}
      {message && (
        <p role="status" data-service-result="">
          {t(message)}
        </p>
      )}
      {choice && (
        <DraftForm
          className="monitor-decision"
          aria-labelledby="monitor-decision-title"
          onSubmit={(e) => {
            e.preventDefault();
            void apply(e.currentTarget);
          }}
        >
          <h4 id="monitor-decision-title">
            {t(actionNames[choice.action])} · {t("Connectivity monitor")}
          </h4>
          <code>{monitorUnit}</code>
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
              ref={passwordField}
              name="password"
              autoComplete="current-password"
              required
              maxLength={1024}
              disabled={busy || !!conflict}
            />
          </label>
          <div className="dashboard-actions">
            <button
              className="primary-button"
              type="submit"
              disabled={busy || checking || failed || !!conflict}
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
          {conflict && <p role="alert">{t(changed)}</p>}
        </DraftForm>
      )}
      {workstation && entries ? (
        <div className="service-list">
          <label>
            {t("Filter services")}
            <input
              type="search"
              value={query}
              disabled={!!choice || busy}
              maxLength={120}
              onChange={(e) => filter(e.target.value)}
            />
          </label>
          <table aria-label={t("Service control")}>
            <thead>
              <tr>
                {[
                  "Service",
                  "Status",
                  "Installed",
                  "On boot",
                  "Active",
                  "Failed",
                  "Related services",
                  "Actions",
                ].map((name) => (
                  <th key={name} scope="col">
                    {t(name)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {visible?.map((entry) => (
                <tr key={entry.id} data-service={entry.id}>
                  <th scope="row">
                    {label(entry)}
                    {knownService(entry.id) && (
                      <Link
                        to={sections.diagnostics.path}
                        state={{ journalService: entry.id }}
                        aria-label={t("Service journal") + " · " + label(entry)}
                      >
                        {t("Journal")}
                      </Link>
                    )}
                  </th>
                  {cells(entry).map(([field, value], i) => (
                    <td
                      key={field}
                      data-label={field}
                      data-run-state={
                        i === 0 && !failed ? entry.state : undefined
                      }
                    >
                      {value}
                    </td>
                  ))}
                  <td data-label={t("Related services")}>
                    {entry.dependencies.join(", ") || "—"}
                  </td>
                  <td data-label={t("Actions")}>{controls(entry)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!visible?.length && (
            <p role="status">{t("No matching services.")}</p>
          )}
        </div>
      ) : (
        <div className="probe-grid">
          {entries?.map((entry) => (
            <article key={entry.id} data-service={entry.id}>
              <div className="dashboard-heading">
                <strong>{label(entry)}</strong>
                <b>{cells(entry)[0][1]}</b>
              </div>
              <dl>
                {cells(entry)
                  .slice(1)
                  .map(([key, v]) => (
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
              {controls(entry)}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
