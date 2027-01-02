import { useCallback, useRef, useState } from "react";
import DraftForm from "./DraftForm";
import AccessApproval from "./AccessApproval";
import { useAuth } from "./auth";
import { jsonBody } from "./api";
import { useLocale } from "./locale";
import { usePanelRead } from "./usePanelRead";
import { useUnsaved } from "./drafts";
import {
  inventory,
  matchesInventory,
  validLimits,
  type Inventory,
} from "./accessState";

const path = "/api/auth/sessions";
const unknown = "Outcome unknown. Refresh before retrying.";

function SessionFacts({ row }: { row: Inventory["sessions"][number] }) {
  const { t, language } = useLocale();
  return (
    <dl className="access-times">
      {(
        [
          ["Signed in", row.created],
          ["Last activity", row.seen],
          ["Expires", row.expires],
          ["Absolute deadline", row.limit],
        ] as const
      ).map(([label, ts]) => (
        <div key={label}>
          <dt>{t(label)}</dt>
          <dd>
            {ts ? (
              <time dateTime={new Date(ts * 1000).toISOString()}>
                {new Date(ts * 1000).toLocaleString(language)}
              </time>
            ) : (
              t("Unavailable")
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}
export default function AccountSessions() {
  const { t, language } = useLocale();
  const { api, sessionRevoked } = useAuth();
  const [data, setData] = useState<Inventory>();
  const [choice, choose] = useState("policy");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [edit, setEdit] = useState(0);
  const leave = useUnsaved(false, "sessions");
  const lock = useRef(false);
  const feedback = useRef<HTMLParagraphElement>(null);
  const operation = useRef<HTMLSelectElement>(null);
  const receive = useCallback((value: Inventory) => {
    setData(inventory(value));
    choose("policy");
    setInvalid(false);
  }, []);
  const read = usePanelRead(path, receive);
  const current = data?.sessions.find((row) => row.current);
  const others = data?.sessions.filter((row) => !row.current) ?? [];
  const target = others.find((row) => row.id === choice);
  const locked = busy || read.blocked || !!read.error || !!error;

  function reload() {
    if (busy || read.blocked) return;
    leave("sessions", () => {
      setNotice("");
      setError("");
      setInvalid(false);
      setEdit((n) => n + 1);
      read.refresh();
    });
  }
  function select(value: string, focus = false) {
    if (locked) return;
    const switchTo = () => {
      setNotice("");
      setInvalid(false);
      choose(value);
      if (focus) requestAnimationFrame(() => operation.current?.focus());
    };
    if (value === choice) operation.current?.focus();
    else leave("sessions", switchTo);
  }

  async function apply(form: HTMLFormElement) {
    if (!data || locked || lock.current) return;
    const f = new FormData(form);
    const policy =
      choice === "policy"
        ? { idle: Number(f.get("idle")), absolute: Number(f.get("absolute")) }
        : undefined;
    if (policy && !validLimits(policy)) {
      setInvalid(true);
      form.querySelector<HTMLInputElement>("[name=idle]")?.focus();
      return;
    }
    if (
      !f.has("confirm") ||
      !f.get("password") ||
      (!target && !["policy", "others", "all"].includes(choice))
    )
      return;
    const body = jsonBody({
      action: target ? "revoke" : choice,
      revision: data.revision,
      id: target?.id ?? "",
      policy,
      password: f.get("password"),
      confirm: true,
    });
    lock.current = true;
    form.reset();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const reply = await api(path, { method: "POST", ...body });
      if (choice === "all" && reply.status === 204) {
        sessionRevoked();
        return;
      }
      if (!reply.ok) {
        setError(
          reply.status === 409
            ? "Sessions changed. Refresh the list."
            : reply.status === 429
              ? "Too many attempts. Try again later."
              : reply.status === 400
                ? "Check both time limits."
                : reply.status >= 500
                  ? unknown
                  : "Operation denied. Check the password and refresh.",
        );
        return;
      }
      const after = inventory(await reply.json());
      if (
        reply.status !== 200 ||
        choice === "all" ||
        !matchesInventory(data, after, choice, policy)
      )
        throw Error();
      setData(after);
      choose("policy");
      setNotice("Session settings verified.");
    } catch {
      setError(unknown);
    } finally {
      lock.current = false;
      setBusy(false);
      requestAnimationFrame(() => feedback.current?.focus());
    }
  }
  return (
    <section
      className="static-wan-form access-panel"
      data-sessions=""
      aria-labelledby="access-title"
    >
      <div className="access-head">
        <h2 id="access-title">{t("Administrator sessions")}</h2>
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
              ? "Session list unavailable."
              : read.loading || busy
                ? "Loading…"
                : notice),
        )}
      </p>
      {data && current && !read.denied && (
        <>
          {read.error && <p>{t("The displayed data may be out of date.")}</p>}
          <article className="access-row" data-current="true">
            <h3>{t("This session")}</h3>
            <SessionFacts row={current} />
            <p>
              {t(
                "Use the account controls to change your password or sign out here. Changing the password ends every session.",
              )}
            </p>
          </article>
          <h3>
            {t("Other sessions")} · {others.length}
          </h3>
          {others.length === 0 ? (
            <p>{t("No other active sessions.")}</p>
          ) : (
            <div className="access-others">
              {others.map((row, i) => (
                <article
                  className="access-row"
                  data-current="false"
                  key={row.id}
                >
                  <div className="access-head">
                    <h4>
                      {t("Session")} {i + 1}
                    </h4>
                    <button
                      className="refresh-button"
                      type="button"
                      disabled={locked}
                      aria-pressed={choice === row.id}
                      onClick={() => select(row.id, true)}
                    >
                      {t("End session")} {i + 1}
                    </button>
                  </div>
                  <SessionFacts row={row} />
                </article>
              ))}
            </div>
          )}
          <div className="access-editor">
            <label>
              {t("Session operation")}
              <select
                ref={operation}
                name="operation"
                value={choice}
                disabled={locked}
                onChange={(e) => select(e.target.value)}
              >
                <option value="policy">{t("Set limits for new logins")}</option>
                {others.map((row, i) => (
                  <option value={row.id} key={row.id}>
                    {t("End session")} {i + 1} ·{" "}
                    {row.created
                      ? new Date(row.created * 1000).toLocaleString(language)
                      : t("Unavailable")}
                  </option>
                ))}
                <option disabled={!others.length} value="others">
                  {t("End other sessions")}
                </option>
                <option value="all">
                  {t("Sign out everywhere, including here")}
                </option>
              </select>
            </label>
            {!read.error && !error && (
              <DraftForm
                key={data.revision + ":" + choice + ":" + edit}
                draftScope="sessions"
                onReset={() => setInvalid(false)}
                onSubmit={(e) => {
                  e.preventDefault();
                  void apply(e.currentTarget);
                }}
              >
                <fieldset disabled={locked}>
                  <legend>
                    {t(
                      choice === "policy"
                        ? "Set limits for new logins"
                        : choice === "all"
                          ? "Sign out everywhere, including here"
                          : target
                            ? "End session"
                            : "End other sessions",
                    )}
                  </legend>
                  {choice === "policy" ? (
                    <>
                      <p>
                        {t(
                          "New logins only. Choose 1 to 720 minutes. Idle time cannot exceed the absolute limit.",
                        )}
                      </p>
                      <div className="access-limits">
                        {(["idle", "absolute"] as const).map((name) => (
                          <label key={name}>
                            {t(
                              name === "idle"
                                ? "Idle limit (minutes)"
                                : "Absolute limit (minutes)",
                            )}
                            <input
                              type="number"
                              min="1"
                              max="720"
                              name={name}
                              defaultValue={data.policy[name]}
                              required
                              aria-invalid={invalid}
                              onChange={() => setInvalid(false)}
                            />
                          </label>
                        ))}
                      </div>
                      {invalid && (
                        <p role="alert">{t("Check both time limits.")}</p>
                      )}
                    </>
                  ) : (
                    <>
                      {target && <SessionFacts row={target} />}
                      <p role="alert">
                        {t("Affected browsers must sign in again.")}
                      </p>
                    </>
                  )}
                  <AccessApproval label={t("Apply")} />
                </fieldset>
              </DraftForm>
            )}
          </div>
        </>
      )}
    </section>
  );
}
