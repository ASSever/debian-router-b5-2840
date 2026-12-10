import { useCallback, useEffect, useState } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type AuditEvent = {
  id: number;
  time: string;
  session_id: string;
  correlation_id: string;
  action: string;
  object_type: string;
  result: string;
  revision_before: number | null;
  revision_after: number | null;
  source_revision: number | null;
};

type AuditPage = { events: AuditEvent[]; next: number | null };

export default function ConfigAuditPanel() {
  const api = useApi();
  const { t, language } = useLocale();
  const [page, setPage] = useState<AuditPage | null>(null);
  const [etag, setETag] = useState<string | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  const read = useCallback(
    async (before?: number, signal?: AbortSignal) => {
      setBusy(true);
      setETag(null);
      try {
        const path = before
          ? `/api/config/audit?before=${before}`
          : "/api/config/audit";
        const response = await requireOK(await api(path, { signal }));
        const next: AuditPage = await response.json();
        if (!Array.isArray(next.events))
          throw new Error("Invalid audit response");
        const desired = await api("/api/config/desired", { signal });
        if (!signal?.aborted) {
          setPage(next);
          setETag(desired.ok ? desired.headers.get("ETag") : null);
        }
      } catch {
        if (!signal?.aborted)
          setError("Could not refresh the configuration audit.");
      } finally {
        if (!signal?.aborted) setBusy(false);
      }
    },
    [api],
  );

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(
      () => void read(undefined, controller.signal),
      0,
    );
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [read]);

  async function restore(revision: number) {
    if (busy || !etag) return;
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const options = jsonBody({ revision });
      const headers = new Headers(options.headers);
      headers.set("If-Match", etag);
      const response = await api("/api/config/desired/rollback", {
        ...options,
        method: "POST",
        headers,
      });
      await requireOK(response);
      setStatus("The draft was restored as a new revision.");
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 412) {
        setError(
          "The draft changed. Review the current revision before retrying.",
        );
      } else if (
        reason instanceof ApiError &&
        reason.code === "revision_unavailable"
      ) {
        setError("That draft revision is no longer available.");
      } else {
        setError("Could not restore the draft revision.");
      }
    } finally {
      await read();
    }
  }

  async function download() {
    setBusy(true);
    setError("");
    try {
      const response = await requireOK(await api("/api/config/audit/export"));
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = "router-audit.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    } catch {
      setError("Could not export the configuration audit.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      className="static-wan-card"
      aria-labelledby="config-audit-title"
      aria-busy={busy}
    >
      <h2 id="config-audit-title">{t("Configuration audit")}</h2>
      {etag && (
        <p>
          {t("Current draft revision")} {etag.replaceAll('"', "")}
        </p>
      )}
      <div className="static-wan-actions">
        <button
          className="refresh-button"
          type="button"
          disabled={busy}
          onClick={() => {
            setError("");
            void read();
          }}
        >
          {t("Newest events")}
        </button>
        <button
          className="refresh-button"
          type="button"
          disabled={busy}
          onClick={() => void download()}
        >
          {t("Export audit JSON")}
        </button>
      </div>
      {error && <p role="alert">{t(error)}</p>}
      {status && <p role="status">{t(status)}</p>}
      {busy && !page && <p role="status">{t("Reading audit…")}</p>}
      {page?.events.length === 0 && (
        <p>{t("No configuration changes recorded.")}</p>
      )}
      {page && page.events.length > 0 && (
        <ol className="config-audit-events">
          {page.events.map((event) => (
            <li key={event.id}>
              <p>
                <time dateTime={event.time}>
                  {new Date(event.time).toLocaleString(language, {
                    timeZone: "UTC",
                  })}{" "}
                  UTC
                </time>
              </p>
              <p>
                <strong>
                  {event.object_type} · {event.action}
                </strong>{" "}
                · {event.result}
              </p>
              {event.revision_before !== null && (
                <p>
                  {t("Revision")} {event.revision_before} →{" "}
                  {event.revision_after}
                  {event.source_revision !== null &&
                    ` (${t("Source revision")} ${event.source_revision})`}
                </p>
              )}
              <p>
                {t("Correlation ID")} <code>{event.correlation_id}</code>
              </p>
              {event.session_id && (
                <p>
                  {t("Session ID")} <code>{event.session_id}</code>
                </p>
              )}
              {event.object_type === "desired-config" &&
                event.result === "success" &&
                event.revision_before !== null && (
                  <button
                    className="refresh-button"
                    type="button"
                    disabled={busy || !etag}
                    onClick={() => void restore(event.revision_before!)}
                  >
                    {t("Restore draft revision {revision}", {
                      revision: event.revision_before,
                    })}
                  </button>
                )}
            </li>
          ))}
        </ol>
      )}
      {page?.next != null && (
        <button
          className="refresh-button"
          type="button"
          disabled={busy}
          onClick={() => {
            setError("");
            void read(page.next!);
          }}
        >
          {t("Older events")}
        </button>
      )}
    </section>
  );
}
