import { useEffect, useRef, useState } from "react";
import { resolveService } from "./serviceRegistry";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";
import { categories, serviceUnit, journalPage } from "./diagnosticData";
type JournalPage = ReturnType<typeof journalPage>;
const endpoint = "/api/diagnostics/journal";
export default function ServiceJournal({ service }: { service?: string }) {
  const api = useApi(),
    { t, language } = useLocale();
  const stamp = (time: string) => new Date(time).toLocaleString(language);
  const [attempt, retry] = useState(0);
  const [units, setUnits] = useState<string[]>([]);
  const [unit, setUnit] = useState("");
  const [priority, setPriority] = useState(4),
    [minutes, setMinutes] = useState(60),
    [limit, setLimit] = useState(25);
  const [notice, setNotice] = useState(""),
    [page, setPage] = useState<JournalPage>();
  const [busy, setBusy] = useState(false),
    [tail, setTail] = useState(false);
  const job = useRef<AbortController | null>(null);
  useEffect(() => {
    const c = new AbortController();
    void api(endpoint, { signal: c.signal })
      .then(requireOK)
      .then(async (r) => {
        const names: unknown = await r.json();
        if (
          !Array.isArray(names) ||
          !names.length ||
          names.length > 64 ||
          !names.every(serviceUnit) ||
          new Set(names).size !== names.length
        )
          throw Error();
        if (!c.signal.aborted) {
          setUnits(names);
          const selected = service
            ? resolveService(service, names)
            : names.find((n) => n === "debian-router-api.service") || names[0];
          setUnit(selected);
          if (!selected)
            setNotice("The selected service is not available in this journal.");
        }
      })
      .catch(() => {
        if (!c.signal.aborted) setNotice("Journal unavailable. Try again.");
      });
    function hide() {
      if (document.hidden) stop();
    }
    document.addEventListener("visibilitychange", hide);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      c.abort();
      job.current?.abort();
      job.current = null;
    };
  }, [api, attempt, service]);
  function clear() {
    setNotice("");
    setPage(undefined);
  }
  function stop() {
    job.current?.abort();
    job.current = null;
    setTail(false);
    setBusy(false);
  }
  async function load(cursor = "", follow = false) {
    if (job.current || !unit) return;
    const c = new AbortController();
    job.current = c;
    setBusy(true);
    setTail(follow);
    clear();
    try {
      for (let i = 0; i < 60 && !c.signal.aborted; i++) {
        const r = await api(endpoint, {
          method: "POST",
          signal: c.signal,
          timeoutMs: 6500,
          ...jsonBody({ unit, priority, minutes, limit, cursor }),
        });
        if (!r.ok) {
          if (!c.signal.aborted) {
            setPage(undefined);
            setNotice(
              r.status === 409
                ? "Journal changed. Read the newest events again."
                : r.status === 429
                  ? "Wait two seconds before reading again."
                  : "Journal unavailable. Try again.",
            );
          }
          return;
        }
        const next = journalPage(await r.json(), limit, priority, unit);
        if (c.signal.aborted) return;
        setPage(next);
        if (!follow) return;
        await new Promise<void>((resolve) => {
          const finish = () => {
            clearTimeout(timer);
            c.signal.removeEventListener("abort", finish);
            resolve();
          };
          const timer = setTimeout(finish, 5000);
          c.signal.addEventListener("abort", finish, { once: true });
        });
      }
    } catch {
      if (!c.signal.aborted) {
        setPage(undefined);
        setNotice("Journal unavailable. Try again.");
      }
    } finally {
      if (job.current === c) stop();
    }
  }
  function save(value: JournalPage) {
    const data = JSON.stringify(
      {
        unit,
        priority,
        minutes,
        limit,
        generated_at: value.generated_at,
        partial: value.partial,
        more: !!value.next,
        events: value.events,
        context: value.context,
      },
      null,
      2,
    );
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([data], { type: "application/json" }),
    );
    a.download = "service-events.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  return (
    <section
      className="probe-panel check-view"
      data-service-journal=""
      aria-label={t("Service journal")}
    >
      <h2>{t("Service journal")}</h2>
      <p>
        {t(
          "Current boot, newest first. Up to 150 events. Only time, priority and a general reason are shown. Follow refreshes the latest page every five seconds, up to 60 times.",
        )}
      </p>
      <div className="probe-grid">
        <article>
          <label>
            {t("Service")}
            <select
              name="journal-unit"
              disabled={busy}
              value={unit}
              onChange={(e) => {
                clear();
                setUnit(e.target.value);
              }}
            >
              {!unit && (
                <option value="" disabled>
                  {t("Select a service")}
                </option>
              )}
              {units.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </label>
          <label>
            {t("Priority")}
            <select
              name="journal-priority"
              value={priority}
              disabled={busy}
              onChange={(e) => {
                clear();
                setPriority(Number(e.target.value));
              }}
            >
              <option value="3">{t("Errors and above")}</option>
              <option value="4">{t("Warnings and above")}</option>
              <option value="6">{t("Info and above")}</option>
            </select>
          </label>
        </article>
        <article>
          <label>
            {t("Period")}
            <select
              name="journal-period"
              disabled={busy}
              value={minutes}
              onChange={(e) => {
                clear();
                setMinutes(Number(e.target.value));
              }}
            >
              <option value="15">{t("15 minutes")}</option>
              <option value="60">{t("1 hour")}</option>
              <option value="1440">{t("24 hours")}</option>
            </select>
          </label>
          <label>
            {t("Events per page")}
            <select
              name="journal-limit"
              disabled={busy}
              value={limit}
              onChange={(e) => {
                clear();
                setLimit(Number(e.target.value));
              }}
            >
              {[10, 25, 50].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </label>
        </article>
      </div>
      <div className="dashboard-actions">
        {busy ? (
          <button type="button" onClick={stop} data-journal-stop="">
            {t(tail ? "Stop following" : "Cancel")}
          </button>
        ) : (
          <>
            <button
              type="button"
              data-journal-read=""
              disabled={!unit}
              onClick={() => void load()}
            >
              {t("Read latest")}
            </button>
            <button
              type="button"
              data-journal-follow=""
              disabled={!unit}
              onClick={() => void load("", true)}
            >
              {t("Follow journal")}
            </button>
            {page?.next && (
              <button type="button" onClick={() => void load(page.next)}>
                {t("Older events")}
              </button>
            )}
          </>
        )}
        {page && (
          <button type="button" onClick={() => save(page)}>
            {t("Save this page")}
          </button>
        )}
      </div>
      <p role="status">
        {notice
          ? t(notice)
          : !unit || (busy && !page)
            ? t("Loading…")
            : tail
              ? t("Following journal")
              : ""}
      </p>
      {!unit && notice && (
        <button
          type="button"
          onClick={() => {
            clear();
            retry((n) => n + 1);
          }}
        >
          {t("Retry")}
        </button>
      )}
      {page && (
        <article data-journal-page="">
          <p>
            {stamp(page.generated_at)} · {t("Current configuration revision")}{" "}
            {page.context.revision ?? "—"}
          </p>
          {page.partial && (
            <strong>
              {t("Partial report. Some events or context are missing.")}
            </strong>
          )}
          {page.context.changes.length > 0 && (
            <details>
              <summary>{t("Recent revision changes for comparison")}</summary>
              <ul>
                {page.context.changes.map((x) => (
                  <li key={x.after}>
                    {stamp(x.at)} · {x.before} → {x.after}
                  </li>
                ))}
              </ul>
            </details>
          )}
          {!page.events.length ? (
            <p>{t("No matching events.")}</p>
          ) : (
            <ol>
              {page.events.map((x, i) => (
                <li key={i} data-journal-category={x.category}>
                  <time dateTime={x.at}>{stamp(x.at)}</time>
                  {" · P"}
                  {x.priority} · {t(categories[x.category] || "Other event")}
                </li>
              ))}
            </ol>
          )}
        </article>
      )}
    </section>
  );
}
