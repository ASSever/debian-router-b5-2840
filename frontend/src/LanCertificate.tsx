import { useCallback, useEffect, useRef, useState } from "react";
import DraftForm from "./DraftForm";
import AccessApproval from "./AccessApproval";
import { useUnsaved } from "./drafts";
import { useApi } from "./auth";
import { jsonBody } from "./api";
import { useLocale } from "./locale";
import { usePanelRead } from "./usePanelRead";
import {
  availableTrials,
  certificate,
  matchesTrial,
  trials,
  type Certificate,
  type Trial,
} from "./accessState";

const endpoint = "/api/lan-tls";
const failed =
  "Change not confirmed. Refresh via the trusted address or SSH tunnel.";
type Snapshot = { data: Certificate; until: number | null };
function snapshot(value: Certificate, response: Response): Snapshot {
  const data = certificate(value);
  const server = Date.parse(response.headers.get("Date") ?? "");
  const remaining = data.deadline ? Date.parse(data.deadline) - server : NaN;
  return {
    data,
    until: Number.isFinite(remaining)
      ? performance.now() + Math.min(121000, Math.max(0, remaining))
      : null,
  };
}
export default function LanCertificate() {
  const api = useApi(),
    { t, language } = useLocale();
  const [view, setView] = useState<Snapshot>();
  const [choice, choose] = useState<Trial>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [edit, setEdit] = useState(0);
  const leave = useUnsaved(false, "certificate");
  const feedback = useRef<HTMLParagraphElement>(null);
  const lock = useRef(false);
  const lastDeadline = useRef("");
  const receive = useCallback(
    (value: Certificate, _: boolean, response: Response) => {
      const next = snapshot(value, response);
      setView(next);
      choose(undefined);
    },
    [],
  );
  const read = usePanelRead(endpoint, receive, { revision: String(edit) });
  const data = view?.data;
  const actions = data ? availableTrials(data) : [];
  const action = choice ?? actions[0];
  const confirmation = action === "confirm";
  const canConfirm =
    !!view &&
    location.protocol === "https:" &&
    location.hostname === data?.name &&
    view.until !== null &&
    !data.expired;
  const locked = busy || read.blocked || !!read.error || !!error;
  const state = (active: boolean) => t(active ? "Active" : "Unavailable");

  // The router decides the outcome. Read once after its deadline, even when
  // the browser clock has a different offset. Never resubmit the operation.
  useEffect(() => {
    if (
      !view ||
      view.until === null ||
      busy ||
      read.error ||
      read.loading ||
      lastDeadline.current === view.data.deadline
    )
      return;
    const timer = window.setTimeout(
      () => {
        if (lock.current) return;
        lastDeadline.current = view.data.deadline ?? "";
        setMessage("");
        setEdit((n) => n + 1);
      },
      Math.max(0, view.until - performance.now()) + 500,
    );
    return () => window.clearTimeout(timer);
  }, [view, busy, read.error, read.loading]);

  function reload() {
    if (busy || read.blocked) return;
    leave("certificate", () => {
      setError("");
      setMessage("");
      choose(undefined);
      setEdit((n) => n + 1);
    });
  }

  async function apply(form: HTMLFormElement, submittedAt: number) {
    if (!data || !view || locked || lock.current || !actions.includes(action))
      return;
    const fields = new FormData(form);
    if (!fields.has("confirm") || !fields.get("password")) return;
    const fingerprint = confirmation
      ? String(fields.get("fingerprint") ?? "")
          .replaceAll(":", "")
          .trim()
          .toLowerCase()
      : "";
    if (
      confirmation &&
      (!canConfirm ||
        view.until === null ||
        submittedAt >= view.until ||
        fingerprint !== data.fingerprint)
    ) {
      form.reset();
      setError(failed);
      feedback.current?.focus();
      return;
    }
    const body = jsonBody({
      action,
      fingerprint,
      password: fields.get("password"),
      confirm: true,
      revision: data.revision,
    });
    lock.current = true;
    form.reset();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const reply = await api(endpoint, { method: "POST", ...body });
      if (reply.status !== 200) throw Error();
      const next = snapshot(await reply.json(), reply);
      if (!matchesTrial(data, next.data, action)) throw Error();
      setView(next);
      choose(undefined);
      setMessage(
        next.data.deadline
          ? "Certificate trial started."
          : action === "confirm"
            ? "LAN certificate confirmed."
            : "Certificate trial canceled.",
      );
    } catch {
      setError(failed);
    } finally {
      lock.current = false;
      setBusy(false);
      requestAnimationFrame(() => feedback.current?.focus());
    }
  }

  return (
    <section
      className="static-wan-form access-panel"
      data-lan-cert=""
      aria-labelledby="access-cert"
    >
      <div className="access-head">
        <h2 id="access-cert">{t("LAN certificate")}</h2>
        <button
          type="button"
          className="refresh-button"
          disabled={busy || read.blocked}
          onClick={reload}
        >
          {t("Refresh")}
        </button>
      </div>
      <p
        tabIndex={-1}
        ref={feedback}
        className="access-feedback"
        role={error || read.error ? "alert" : "status"}
      >
        {t(
          error ||
            (read.error
              ? "LAN certificate unavailable."
              : read.loading || busy
                ? "Loading…"
                : message),
        )}
      </p>
      {data && !read.denied && (
        <>
          {read.error && <p>{t("The displayed data may be out of date.")}</p>}
          <div className="access-row">
            <div className="access-head">
              <h3>
                <bdi>{data.name}</bdi>
              </h3>
              <p>
                {t("Valid until")}{" "}
                <time dateTime={data.expires}>
                  {new Date(data.expires).toLocaleString(language)}
                </time>
              </p>
            </div>
            <dl className="access-listeners">
              <div>
                <dt>HTTPS · 8443</dt>
                <dd>{state(data.https8443)}</dd>
              </div>
              <div>
                <dt>HTTPS · 443</dt>
                <dd>{state(data.https443)}</dd>
              </div>
              <div>
                <dt>IPv6 · 8443</dt>
                <dd>{state(data.ipv6)}</dd>
              </div>
            </dl>
            {data.expired && <p role="alert">{t("Expired certificate")}</p>}
            {data.invalid && (
              <p role="alert">
                {t(
                  "Certificate validation failed. Check the active fingerprint.",
                )}
              </p>
            )}
            <dl className="access-keys">
              <div>
                <dt>{t("Active certificate")} · SHA-256</dt>
                <dd>
                  <code data-fingerprint="">{data.fingerprint}</code>
                </dd>
              </div>
              {data.staged && (
                <div>
                  <dt>{t("Staged certificate")} · SHA-256</dt>
                  <dd>
                    <code>{data.staged}</code>
                  </dd>
                </div>
              )}
            </dl>
            <p>
              {t(
                "Compare SHA-256 with the console before trusting the public certificate. Never enter a password after a browser warning.",
              )}
            </p>
            {!locked && (
              <a href="/api/lan-tls/certificate" download="router-lan.crt">
                {t("Download public certificate")}
              </a>
            )}
          </div>
          {data.deadline && (
            <p role="alert">
              {t(
                "Open a new trusted LAN connection and confirm before automatic rollback at",
              )}{" "}
              <time dateTime={data.deadline}>
                {new Date(data.deadline).toLocaleString(language)}
              </time>
            </p>
          )}
          {actions.length > 0 && (
            <div className="access-editor">
              <p>
                {t(
                  "Changing the certificate can interrupt access. Keep the SSH tunnel open.",
                )}
              </p>
              <label>
                {t("Certificate operation")}
                <select
                  name="action"
                  value={action}
                  disabled={locked}
                  onChange={(e) => {
                    const next = e.target.value as Trial;
                    if (actions.includes(next))
                      leave("certificate", () => {
                        setMessage("");
                        choose(next);
                      });
                  }}
                >
                  {actions.map((key) => (
                    <option value={key} key={key}>
                      {t(trials[key])}
                    </option>
                  ))}
                </select>
              </label>
              {confirmation && !canConfirm ? (
                <p role="alert">
                  {t(
                    "Confirm from a new trusted HTTPS connection using the LAN name. Refresh the trial status first.",
                  )}
                </p>
              ) : (
                !read.error &&
                !error && (
                  <DraftForm
                    key={data.revision + ":" + action + ":" + edit}
                    draftScope="certificate"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void apply(e.currentTarget, performance.now());
                    }}
                  >
                    <fieldset disabled={locked}>
                      <legend>{t(trials[action])}</legend>
                      {confirmation && (
                        <label>
                          {t(
                            "For confirmation only, enter the SHA-256 verified independently via SSH.",
                          )}
                          <input
                            name="fingerprint"
                            autoComplete="off"
                            maxLength={95}
                            required
                          />
                        </label>
                      )}
                      <AccessApproval label={t("Apply")} />
                    </fieldset>
                  </DraftForm>
                )
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
