import DraftForm from "./DraftForm";
import { useEffect, useState } from "react";
import { useAuth } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";

type Inventory = {
  revision: string;
  policy: { idle: number; absolute: number };
  sessions: Array<{
    id: string;
    current: boolean;
    created: number;
    seen: number;
    expires: number;
    limit: number;
  }>;
};
const path = "/api/auth/sessions";
function stamp(seconds: number) {
  return new Date(seconds * 1000).toLocaleString();
}
export default function AccountSessions() {
  const { t } = useLocale();
  const { api, sessionRevoked } = useAuth();
  const [data, setData] = useState<Inventory>();
  const [refresh, load] = useState(0);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [choice, choose] = useState("policy");
  useEffect(() => {
    const c = new AbortController();
    void (async () => {
      try {
        const r = await api(path, { signal: c.signal });
        await requireOK(r);
        const v: Inventory = await r.json();
        if (!c.signal.aborted) {
          setData(v);
          choose("policy");
          setMessage("");
        }
      } catch {
        if (!c.signal.aborted) {
          setData(undefined);
          setMessage("Session list unavailable.");
        }
      }
    })();
    return () => c.abort();
  }, [api, refresh]);
  async function apply(form: HTMLFormElement) {
    if (!data || busy) return;
    const f = new FormData(form);
    const one = choice.startsWith("one-");
    const body = jsonBody({
      action: one ? "revoke" : choice,
      revision: data.revision,
      id: one ? data.sessions[Number(choice.slice(4))].id : "",
      policy:
        choice === "policy"
          ? { idle: Number(f.get("idle")), absolute: Number(f.get("absolute")) }
          : undefined,
      password: f.get("password"),
      confirm: f.has("confirm"),
    });
    form.reset();
    setBusy(true);
    setMessage("");
    try {
      const reply = await api(path, { method: "POST", ...body });
      if (reply.status === 204) {
        sessionRevoked();
        return;
      }
      if (!reply.ok) {
        setMessage(
          reply.status === 409
            ? "Sessions changed. Refresh the list."
            : reply.status === 429
              ? "Too many attempts. Try again later."
              : reply.status === 400
                ? "Check both time limits."
                : "Operation denied. Check the password and refresh.",
        );
        return;
      }
      setData(await reply.json());
      setMessage("Session settings verified.");
      choose("policy");
    } catch {
      setMessage("Outcome unknown. Refresh before retrying.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="probe-panel" data-sessions="">
      <h2>{t("Administrator sessions")}</h2>
      <button type="button" disabled={busy} onClick={() => load((x) => x + 1)}>
        {t("Refresh")}
      </button>
      {message && <p role="status">{t(message)}</p>}
      {!data && !message && <p>{t("Loading…")}</p>}
      {data && (
        <>
          <div className="dashboard-grid">
            {data.sessions.map((row, i) => (
              <article
                className="status-card"
                data-current={row.current}
                key={row.id}
              >
                <h3>
                  {t("Session")} {i + 1}{" "}
                  {row.current && <strong>· {t("This session")}</strong>}
                </h3>
                <dl>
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
                      <dd>{ts ? stamp(ts) : t("Unavailable")}</dd>
                    </div>
                  ))}
                </dl>
              </article>
            ))}
          </div>
          <DraftForm
            key={data.revision}
            onSubmit={(e) => {
              e.preventDefault();
              void apply(e.currentTarget);
            }}
          >
            <fieldset disabled={busy}>
              <label>
                {t("Session operation")}
                <select
                  name="operation"
                  value={choice}
                  onChange={(e) => choose(e.target.value)}
                >
                  <option value="policy">
                    {t("Set limits for new logins")}
                  </option>
                  {data.sessions.map(
                    (row, i) =>
                      !row.current && (
                        <option key={row.id} value={"one-" + i}>
                          {t("End session")} {i + 1} · {stamp(row.created)}
                        </option>
                      ),
                  )}
                  <option value="others">{t("End other sessions")}</option>
                  <option value="all">
                    {t("Sign out everywhere, including here")}
                  </option>
                </select>
              </label>
              {choice === "policy" ? (
                <>
                  <p>
                    {t(
                      "New logins only. Choose 1 to 720 minutes. Idle time cannot exceed the absolute limit.",
                    )}
                  </p>
                  <label>
                    {t("Idle limit (minutes)")}
                    <input
                      type="number"
                      min="1"
                      max="720"
                      name="idle"
                      required
                      defaultValue={data.policy.idle}
                    />
                  </label>
                  <label>
                    {t("Absolute limit (minutes)")}
                    <input
                      type="number"
                      min="1"
                      max="720"
                      name="absolute"
                      required
                      defaultValue={data.policy.absolute}
                    />
                  </label>
                </>
              ) : (
                <p role="alert">{t("Affected browsers must sign in again.")}</p>
              )}
              <label>
                {t("Administrator password")}
                <input
                  name="password"
                  autoComplete="current-password"
                  type="password"
                  required
                />
              </label>
              <label>
                <input type="checkbox" required name="confirm" />
                {t("I confirm this operation")}
              </label>
              <button type="submit">{t("Apply")}</button>
            </fieldset>
          </DraftForm>
        </>
      )}
    </section>
  );
}
