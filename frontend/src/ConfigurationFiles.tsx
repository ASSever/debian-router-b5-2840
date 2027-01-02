import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import ApplySettings from "./ApplySettings";
import ConfigurationDiff from "./ConfigurationDiff";
import {
  downloadSettings,
  fileFormat,
  inspectSettings,
  unavailable,
  type Format,
  type Outcome,
} from "./configurationFile";
import { useOperation } from "./configurationOperation";
import { useUnsaved } from "./drafts";
import "./configurationFiles.css";

function DownloadSettings() {
  const api = useApi();
  const { t, number } = useLocale();
  const [format, setFormat] = useState<Format>("yaml");
  const [status, setStatus] = useState<number | string>();
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => pending.current?.abort(), []);
  async function download() {
    if (busy) return;
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setStatus(undefined);
    setBusy(true);
    try {
      const result = await downloadSettings(api, format, controller.signal);
      if (!controller.signal.aborted) setStatus(result);
    } catch {
      if (!controller.signal.aborted) setStatus(unavailable);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return (
    <div className="settings-action">
      <h3>{t("Editable settings")}</h3>
      <p>
        {t(
          "Edit a copy without passwords or private keys. Keep device names and addresses private.",
        )}
      </p>
      <label>
        {t("File format")}
        <select
          value={format}
          disabled={busy}
          onChange={(event) => {
            setFormat(event.target.value as Format);
            setStatus(undefined);
          }}
        >
          <option value="yaml">YAML</option>
          <option value="json">JSON</option>
        </select>
      </label>
      <button
        type="button"
        className="refresh-button"
        aria-disabled={busy}
        onClick={() => void download()}
      >
        {t("Download settings")}
      </button>
      <p role="status">
        {busy
          ? t("Preparing file…")
          : typeof status === "number"
            ? t("{format} · schema 1 · {size} bytes. Check your downloads.", {
                format: format.toUpperCase(),
                size: number(status),
              })
            : t("B5 settings · schema 1")}
      </p>
      {typeof status === "string" && <p role="alert">{t(status)}</p>}
    </div>
  );
}

function InspectSettings() {
  const api = useApi();
  const { t, number, locale } = useLocale();
  const input = useRef<HTMLInputElement>(null);
  const check = useRef<HTMLButtonElement>(null);
  const choose = useRef<HTMLButtonElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const pending = useRef<AbortController | null>(null);
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome>();
  const operation = useOperation();
  const leave = useUnsaved(false, "fileApproval");
  const [basis, setBasis] = useState<string>();
  const current = basis === operation?.identity;
  const help = useId();
  const format = file && fileFormat(file);

  function select(next?: File) {
    pending.current?.abort();
    pending.current = null;
    setFile(next);
    setOutcome(undefined);
    setBusy(false);
  }
  useLayoutEffect(() => {
    const clear = () => select();
    window.addEventListener("pagehide", clear);
    return () => {
      window.removeEventListener("pagehide", clear);
      pending.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!outcome) return;
    if (
      document.activeElement === check.current ||
      document.activeElement === document.body
    )
      result.current?.focus();
    if (outcome.kind !== "review") return;
    const timer = window.setTimeout(
      () =>
        setOutcome((current) =>
          current === outcome
            ? {
                kind: "failed",
                message: "The preview expired. Check the file again.",
              }
            : current,
        ),
      outcome.lifetime,
    );
    return () => window.clearTimeout(timer);
  }, [outcome]);

  async function inspect() {
    if (!file || busy) return;
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const receipt =
      outcome?.kind === "review" ? outcome.plan.receipt : undefined;
    setBasis(operation?.identity);
    setOutcome(undefined);
    setBusy(true);
    try {
      const next = await inspectSettings(api, file, controller.signal, receipt);
      if (!controller.signal.aborted) setOutcome(next);
    } catch {
      if (!controller.signal.aborted)
        setOutcome({ kind: "failed", message: unavailable });
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return (
    <>
      <div className="settings-action">
        <h3>{t("Compare with this router")}</h3>
        <p id={help}>
          {t(
            "Choose JSON or YAML up to 2 MiB. The router checks the file without saving or applying it.",
          )}
        </p>
        <input
          hidden
          ref={input}
          type="file"
          accept=".json,.yaml,.yml"
          autoComplete="off"
          onChange={(e) => {
            const value = e.target.files?.[0];
            e.target.value = "";
            if (value) leave("fileApproval", () => select(value));
          }}
        />
        <div className="dashboard-actions">
          <button
            type="button"
            className="refresh-button"
            ref={choose}
            aria-describedby={help}
            onClick={() => input.current?.click()}
          >
            {t(file ? "Replace file" : "Choose settings file")}
          </button>
          {file && (
            <button
              type="button"
              className="refresh-button"
              onClick={() =>
                leave("fileApproval", () => {
                  select();
                  choose.current?.focus();
                })
              }
            >
              {t("Clear file")}
            </button>
          )}
        </div>
        {file && (
          <p className="settings-name" role="status">
            <bdi>{file.name}</bdi> ·{" "}
            {format?.toUpperCase() ?? t("Unknown format")} ·{" "}
            {t("{size} bytes", { size: number(file.size) })}
          </p>
        )}
        <button
          type="button"
          className="refresh-button"
          ref={check}
          disabled={!file}
          aria-disabled={busy || !file}
          onClick={() => leave("fileApproval", () => void inspect())}
        >
          {t(outcome?.kind === "review" ? "Recheck comparison" : "Check file")}
        </button>
        {busy && <p role="status">{t("Checking against the router…")}</p>}
      </div>
      {outcome && (
        <div
          className="settings-result"
          ref={result}
          tabIndex={-1}
          data-state={
            outcome.kind === "failed"
              ? "failed"
              : outcome.replaced || !current
                ? "conflict"
                : "review"
          }
        >
          {outcome.kind === "failed" ? (
            <div role="alert">
              <strong>{t(outcome.message)}</strong>
              {outcome.issues && (
                <ul>
                  {outcome.issues.map((issue, i) => (
                    <li key={i}>
                      {t("Line {line}, column {column}", {
                        line: issue.line,
                        column: issue.column,
                      })}{" "}
                      · <code>{issue.path}</code> ·{" "}
                      {locale === "ru" ? issue.fix : issue.fix_en}
                    </li>
                  ))}
                </ul>
              )}
              {outcome.truncated && (
                <p>
                  {t(
                    "Only the first issues are shown. Check again after correcting them.",
                  )}
                </p>
              )}
            </div>
          ) : (
            <>
              {outcome.replaced && (
                <p role="alert">
                  {t(
                    "The previous comparison is out of date. Review the new result below.",
                  )}
                </p>
              )}
              {!current && (
                <p role="alert">
                  {t(
                    "The operation changed. Compare the file again before applying.",
                  )}
                </p>
              )}
              <p>
                {t(
                  "Schema 1 verified. No settings were changed. Supply private credentials separately for a transfer.",
                )}
              </p>
              <p className="settings-expiry">
                {t("Comparison valid until")}{" "}
                <time dateTime={outcome.plan.expires_at}>
                  {new Date(outcome.plan.expires_at).toLocaleTimeString(locale)}
                </time>
              </p>
              <ConfigurationDiff key={outcome.plan.receipt} plan={outcome.plan}>
                {file && format && current && (
                  <ApplySettings
                    review={outcome}
                    file={file}
                    format={format}
                    clear={() => select()}
                  />
                )}
              </ConfigurationDiff>
            </>
          )}
        </div>
      )}
    </>
  );
}

export default function ConfigurationFiles() {
  const { t } = useLocale();
  const title = useId();
  return (
    <section
      id="settings-file"
      className="status-card management-card settings-files"
      aria-labelledby={title}
    >
      <header className="settings-intro">
        <h2 id={title}>{t("Settings file")}</h2>
        <span>JSON · YAML · 2 MiB</span>
      </header>
      <div className="settings-actions">
        <DownloadSettings />
        <InspectSettings />
      </div>
    </section>
  );
}
