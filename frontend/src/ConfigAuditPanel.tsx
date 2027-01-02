import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  downloadAudit,
  readAudit,
  restoreDraft,
  sourceFor,
  type AuditView,
} from "./configAudit";
import {
  readWanProfile,
  wanProtocols,
  wanStates,
  type WanProfile,
} from "./wanProfile";
import "./configAudit.css";

type Task =
  | { kind: "page"; cursors: number[] }
  | { kind: "restore"; current: number; source: number }
  | { kind: "export" }
  | { kind: "wan" };

function restoreError(reason: unknown) {
  if (reason instanceof ApiError) {
    if (reason.status === 412)
      return "The draft changed. Review the current revision before retrying.";
    if (reason.status === 409 && reason.code === "revision_unavailable")
      return "That draft revision is no longer available.";
  }
  return "Draft restore unconfirmed. Read the newest events before deciding what to do next.";
}

export default function ConfigAuditPanel() {
  const api = useApi();
  const { t, language } = useLocale();
  const [view, setView] = useState<AuditView>();
  const [wan, setWan] = useState<WanProfile | null>();
  const [selected, select] = useState<number>();
  const [busy, setBusy] = useState<Task["kind"] | undefined>("page");
  const [error, setError] = useState("");
  const [status, setStatus] = useState<string | number>("");
  const pending = useRef<AbortController | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const confirm = useRef<HTMLDivElement>(null);
  const origin = useRef<HTMLButtonElement | null>(null);

  const run = useCallback(
    async (task: Task, initial = false) => {
      if (pending.current) return;
      const controller = new AbortController();
      pending.current = controller;
      const { signal } = controller;
      setBusy(task.kind);
      setError("");
      setStatus("");
      select(undefined);
      if (task.kind === "page" || task.kind === "restore") {
        setView(undefined);
        setWan(undefined);
      }
      try {
        switch (task.kind) {
          case "page":
            setView(await readAudit(api, task.cursors, signal));
            break;
          case "wan": {
            const profile = await readWanProfile(api, signal);
            signal.throwIfAborted();
            setWan(profile);
            if (!profile)
              setError("Could not read the WAN profile. Try again.");
            break;
          }
          case "export":
            setStatus(await downloadAudit(api, signal));
            break;
          case "restore":
            setView(await restoreDraft(api, task.current, task.source, signal));
            setStatus("The draft was restored as a new revision.");
            break;
        }
      } catch (reason) {
        if (!signal.aborted)
          setError(
            task.kind === "restore"
              ? restoreError(reason)
              : task.kind === "export"
                ? "Could not export the configuration audit."
                : "Could not refresh the configuration audit.",
          );
      } finally {
        if (!signal.aborted) {
          pending.current = null;
          setBusy(undefined);
          if (!initial && (task.kind === "page" || task.kind === "restore"))
            heading.current?.focus();
        }
      }
    },
    [api],
  );

  useEffect(() => {
    const timer = window.setTimeout(
      () => void run({ kind: "page", cursors: [] }, true),
      0,
    );
    return () => {
      window.clearTimeout(timer);
      pending.current?.abort();
      pending.current = null;
    };
  }, [run]);
  useEffect(() => {
    if (selected !== undefined) confirm.current?.focus();
  }, [selected]);

  const draft = view?.draft;
  const current = draft?.revision;
  const next = view?.next;
  const unknown = wan === null ? t("Unavailable") : t("Not read yet");
  const cancel = () => {
    select(undefined);
    origin.current?.focus();
  };
  return (
    <section
      className="status-card management-card config-audit"
      aria-labelledby="config-audit-title"
      aria-busy={!!busy}
    >
      <header>
        <h2 id="config-audit-title" tabIndex={-1} ref={heading}>
          {t("Configuration audit")}
        </h2>
        {view && (
          <span data-audit-page>
            {t("Page {page} · {count} events", {
              page: view.cursors.length + 1,
              count: view.events.length,
            })}
          </span>
        )}
      </header>
      <p>
        {t(
          "Restoring a draft creates a revision. The running network and services stay unchanged.",
        )}
      </p>
      <dl className="audit-layers">
        <div>
          <dt>
            {t("Current draft revision")} {current ?? "—"}
          </dt>
          <dd data-draft={current}>
            {draft
              ? t(
                  draft.mode === "unknown"
                    ? "Unknown"
                    : wanProtocols[draft.mode],
                )
              : "—"}
          </dd>
        </div>
        <div>
          <dt>{t("Applied WAN profile")}</dt>
          <dd data-applied>
            {wan ? (
              <>
                {t(wanProtocols[wan.protocol])} · {t("Revision")} {wan.revision}
              </>
            ) : (
              unknown
            )}
          </dd>
        </div>
        <div>
          <dt>{t("Observed WAN state")}</dt>
          <dd data-observed>
            {wan ? (
              <>
                {t(wanStates[wan.state])} ·{" "}
                {t(
                  wan.physical_carrier === null
                    ? "Link signal unknown"
                    : wan.physical_carrier
                      ? "Link signal detected"
                      : "No carrier",
                )}
              </>
            ) : (
              unknown
            )}
          </dd>
        </div>
      </dl>
      <div className="audit-actions">
        <button
          className="refresh-button"
          type="button"
          disabled={!!busy}
          onClick={() => void run({ kind: "page", cursors: [] })}
        >
          {t("Newest events")}
        </button>
        <button
          className="refresh-button"
          type="button"
          disabled={!!busy}
          onClick={() => void run({ kind: "wan" })}
        >
          {t("Read WAN profile")}
        </button>
        <button
          className="refresh-button"
          type="button"
          disabled={!!busy}
          onClick={() => void run({ kind: "export" })}
        >
          {t("Export audit JSON")}
        </button>
      </div>
      <p>
        {t(
          "Export includes up to 1,000 events from the last 30 days across all pages.",
        )}
      </p>
      {error && <p role="alert">{t(error)}</p>}
      {view && !draft && (
        <p role="alert">
          {t(
            "Draft unavailable. Refresh the newest events to enable revision selection.",
          )}
        </p>
      )}
      {busy && !view && (
        <p role="status">
          {t(
            busy === "restore"
              ? "Preparing a draft revision…"
              : "Reading audit…",
          )}
        </p>
      )}
      {status !== "" && (
        <p role="status">
          {typeof status === "number"
            ? t("Prepared {count} events for download.", { count: status })
            : t(status)}
        </p>
      )}
      {view && (
        <>
          <div className="audit-actions">
            <button
              className="refresh-button"
              type="button"
              disabled={!!busy || !view.cursors.length}
              onClick={() =>
                void run({ kind: "page", cursors: view.cursors.slice(0, -1) })
              }
            >
              {t("Newer events")}
            </button>
            <button
              className="refresh-button"
              type="button"
              disabled={!!busy || !next}
              onClick={() =>
                next &&
                void run({ kind: "page", cursors: [...view.cursors, next] })
              }
            >
              {t("Older events")}
            </button>
          </div>
          {!view.events.length ? (
            <p>{t("No configuration changes recorded.")}</p>
          ) : (
            <ol
              className="config-audit-events"
              aria-label={t("Configuration audit")}
            >
              {view.events.map((row) => {
                const source = sourceFor(row, view);
                const chosen = selected === row.id;
                return (
                  <li key={row.id} data-selected={chosen}>
                    <div className="audit-event">
                      <time dateTime={row.time}>
                        {new Date(row.time).toLocaleString(language, {
                          timeZone: "UTC",
                        })}{" "}
                        UTC
                      </time>
                      <strong>
                        {row.object_type} · {row.action}
                      </strong>
                      <code>{row.result}</code>
                    </div>
                    {row.revision_before !== null && (
                      <p>
                        {t("Revision")} {row.revision_before} →{" "}
                        {row.revision_after}
                        {row.source_revision !== null &&
                          " · " +
                            t("Source revision") +
                            " " +
                            row.source_revision}
                      </p>
                    )}
                    <div className="audit-meta">
                      <span>
                        {t("Correlation ID")} <code>{row.correlation_id}</code>
                      </span>
                      {row.session_id && (
                        <span>
                          {t("Session ID")} <code>{row.session_id}</code>
                        </span>
                      )}
                    </div>
                    {source !== null && current !== undefined && (
                      <>
                        <button
                          type="button"
                          className="refresh-button"
                          disabled={!!busy}
                          aria-expanded={chosen}
                          onClick={(e) => {
                            if (chosen) return cancel();
                            origin.current = e.currentTarget;
                            setError("");
                            setStatus("");
                            select(row.id);
                          }}
                        >
                          {t("Review draft revision {revision}", {
                            revision: source,
                          })}
                        </button>
                        {chosen && (
                          <div
                            className="audit-review"
                            tabIndex={-1}
                            ref={confirm}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                cancel();
                              }
                            }}
                          >
                            <h3>
                              {t(
                                "Copy draft {source} into new revision {next}?",
                                { source, next: current + 1 },
                              )}
                            </h3>
                            <p>
                              {t(
                                "Current revision is {current}. Only the draft will change. Up to 256 snapshots are kept for 30 days.",
                                { current },
                              )}
                            </p>
                            <div className="audit-actions">
                              <button
                                className="refresh-button"
                                type="button"
                                disabled={!!busy}
                                onClick={cancel}
                              >
                                {t("Cancel")}
                              </button>
                              <button
                                className="refresh-button"
                                type="button"
                                disabled={!!busy}
                                onClick={() =>
                                  void run({ kind: "restore", current, source })
                                }
                              >
                                {t("Restore draft revision {revision}", {
                                  revision: source,
                                })}
                              </button>
                            </div>
                          </div>
                        )}
                      </>
                    )}
                  </li>
                );
              })}
            </ol>
          )}
          {view.events.length > 3 && (
            <button
              className="refresh-button"
              type="button"
              onClick={() => heading.current?.focus()}
            >
              {t("Back to audit controls")}
            </button>
          )}
        </>
      )}
    </section>
  );
}
