import { useRef, useState } from "react";
import { useUnsaved } from "./drafts";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  actions,
  matches,
  parseExclusions,
  validStatus,
  type Change,
  type ZapretState,
} from "./zapret";
import "./zapret.css";

const endpoint = "/api/zapret/";
const errors: Record<string, string> = {
  zapret_changed: "Zapret changed. Reload before editing.",
  zapret_busy: "Another configuration change is running.",
  zapret_invalid: "Check the profile and the list of unique domains.",
  zapret_incompatible: "Check the managed interfaces and forwarding rules.",
  zapret_rolled_back: "Change failed. The previous Zapret state was restored.",
  zapret_rollback_failed:
    "Recovery failed. Check the service from the console.",
};
const uncertain =
  "Change not confirmed. Check Zapret status before trying again.";

export default function ZapretPanel() {
  const api = useApi();
  const { t, number } = useLocale();
  const [state, setState] = useState<ZapretState>();
  const [profile, setProfile] = useState<ZapretState["profile"]>("alt11");
  const [hosts, setHosts] = useState("");
  const [review, setReview] = useState<Change>();
  const [approve, setApprove] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState(false);
  const lock = useRef(false);
  const cancel = useRef<HTMLButtonElement>(null);
  const opener = useRef<HTMLButtonElement | null>(null);
  const feedback = useRef<HTMLParagraphElement>(null);
  const parsed = parseExclusions(hosts);
  const listChanged = !!state && hosts !== state.exceptions.join("\n");
  const profileChanged = !!state && state.profile !== profile;
  const dirty = listChanged || profileChanged;
  const leave = useUnsaved(dirty, "zapret");
  const locked = busy || !!error || !!review;
  const sameList = parsed.entries.join("\n") === state?.exceptions.join("\n");
  const switchOff = state?.enabled || state?.active;
  const enabledChange = switchOff ? "disable" : "enable";

  function reset(value: ZapretState) {
    setProfile(value.profile);
    setHosts(value.exceptions.join("\n"));
    setApprove(false);
  }
  async function read() {
    const response = await api(endpoint + "status", {
      cache: "no-store",
      retryRead: false,
    });
    if (!response.ok) throw Error();
    const data: ZapretState = await response.json();
    if (!validStatus(data)) throw Error();
    return data;
  }
  async function reload() {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError("");
    setNotice(false);
    setApprove(false);
    try {
      const fresh = await read();
      setState(fresh);
      reset(fresh);
    } catch {
      setError("Zapret status unavailable.");
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  function start(action: Change, button: HTMLButtonElement) {
    if (locked || !state || (!state.compatible && action !== "disable")) return;
    opener.current = button;
    setNotice(false);
    setReview(action);
    requestAnimationFrame(() => cancel.current?.focus());
  }
  async function apply() {
    if (!state || !review || lock.current || error) return;
    const service = review === "enable" || review === "disable";
    if (review === "enable" && !approve) return;
    if (service && dirty) return;
    if (review === "exceptions" && (parsed.error || sameList || profileChanged))
      return;
    if (review === "profile" && (!profileChanged || listChanged)) return;
    const want = { ...state };
    if (service) want.active = want.enabled = review === "enable";
    if (review === "profile") want.profile = profile;
    if (review === "exceptions") want.exceptions = parsed.entries;
    const payload =
      review === "profile"
        ? { profile }
        : review === "exceptions"
          ? parsed.entries.length
            ? { exceptions: parsed.entries }
            : { clear: true }
          : {};
    lock.current = true;
    setBusy(true);
    setApprove(false);
    let result: ZapretState | undefined;
    let failure = uncertain;
    try {
      const response = await api(endpoint + review, {
        method: "POST",
        timeoutMs: 22000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ revision: state.revision, ...payload }),
      });
      const data = await response.json();
      if (response.ok && validStatus(data)) result = data;
      else if (!response.ok && Object.hasOwn(errors, data?.error))
        failure = errors[data.error];
    } catch {
      // A dropped response can follow a committed operation. Never resend it.
    }
    try {
      const current = await read();
      setState(current);
      const incompatible =
        review !== "disable" &&
        (!current.compatible || result?.compatible === false);
      if (
        !incompatible &&
        result &&
        current.revision === result.revision &&
        matches(current, want) &&
        matches(result, want)
      ) {
        reset(current);
        setNotice(true);
      } else {
        if (
          failure === errors.zapret_rolled_back &&
          state.revision !== current.revision
        )
          failure = uncertain;
        setError(
          result && incompatible
            ? errors.zapret_incompatible
            : result
              ? "The current Zapret settings differ from the reply."
              : failure,
        );
      }
    } catch {
      setError(failure === errors.zapret_rollback_failed ? failure : uncertain);
    } finally {
      lock.current = false;
      setBusy(false);
      setReview(undefined);
      requestAnimationFrame(() => feedback.current?.focus());
    }
  }
  const ports = state && (
    <bdi>
      {state.lan} → {state.wan}
    </bdi>
  );
  const impact =
    review === "disable"
      ? "Stopping removes interception and automatic startup."
      : review === "enable"
        ? "Starting changes forwarded traffic and enables automatic startup."
        : state?.active
          ? "Applying restarts Zapret and may interrupt traffic. Automatic startup stays unchanged."
          : "Saved settings take effect next time Zapret starts. Automatic startup stays unchanged.";
  return (
    <section
      className="static-wan-form zapret-panel"
      aria-labelledby="zapret-title"
    >
      <div className="zapret-head">
        <h3 id="zapret-title">Zapret</h3>
        <button
          type="button"
          className="refresh-button"
          disabled={busy || !!review}
          onClick={() => leave("zapret", () => void reload())}
        >
          {t("Reload Zapret status")}
        </button>
      </div>
      {busy && <p role="status">{t("Checking Zapret…")}</p>}
      {error && (
        <p role="alert" tabIndex={-1} ref={feedback}>
          {t(error)}{" "}
          {error === "Zapret status unavailable."
            ? t(
                "If status remains unavailable, check the service and rules from the console.",
              )
            : state && t("Check the last reading before editing.")}
        </p>
      )}
      {notice && (
        <p role="status" tabIndex={-1} ref={feedback}>
          {t("Zapret change verified.")}
        </p>
      )}
      {state && (
        <>
          <dl className="zapret-status">
            <div>
              <dt>{t("Service")}</dt>
              <dd>{t(state.active ? "Running" : "Stopped")}</dd>
              <dd>
                {t(state.enabled ? "Starts at boot" : "Boot start disabled")}
              </dd>
            </div>
            <div>
              <dt>{t("Traffic profile")}</dt>
              <dd>
                {state.profile === "alt11"
                  ? "ALT11 · TCP + UDP"
                  : "ALT11 · TCP"}
              </dd>
              <dd>{ports}</dd>
            </div>
            <div>
              <dt>{t("Queue 62232")}</dt>
              <dd>{t(state.queued ? "Connected" : "Disconnected")}</dd>
              <dd>
                {number(state.packets)} {t("queued packets")}
              </dd>
            </div>
          </dl>
          <p className="static-wan-note">
            {t(
              "The counter resets on restart. A queued packet may pass unchanged.",
            )}
          </p>
          {error && (
            <p>
              {t("Last observed revision")}{" "}
              <code>{state.revision.slice(0, 12)}</code> ·{" "}
              {t("Saved exclusions")} {number(state.exceptions.length)}
            </p>
          )}
          {!state.compatible && error !== errors.zapret_incompatible && (
            <p role="alert">{t(errors.zapret_incompatible)}</p>
          )}
          <div hidden={!!review}>
            <fieldset
              className="zapret-fields"
              disabled={locked || !state.compatible}
            >
              <legend>{t("Zapret settings")}</legend>
              <div className="zapret-config">
                <div>
                  <label className="static-wan-field">
                    {t("Traffic profile")}
                    <select
                      value={profile}
                      disabled={listChanged}
                      onChange={(e) => {
                        setProfile(
                          e.target.value === "alt11-tcp"
                            ? "alt11-tcp"
                            : "alt11",
                        );
                        setNotice(false);
                        setApprove(false);
                      }}
                    >
                      <option value="alt11">ALT11 · TCP + UDP</option>
                      <option value="alt11-tcp">ALT11 · TCP</option>
                    </select>
                  </label>
                  <p className="static-wan-note">
                    {t("TCP only leaves UDP traffic unprocessed.")}
                  </p>
                  <button
                    className="refresh-button"
                    disabled={!profileChanged || listChanged}
                    type="button"
                    onClick={(e) => start("profile", e.currentTarget)}
                  >
                    {t("Review traffic profile")}
                  </button>
                </div>
                <div>
                  <label className="static-wan-field">
                    {t(
                      "Excluded domains, one per line. Prefix ^ for an exact name.",
                    )}
                    <textarea
                      rows={4}
                      disabled={profileChanged}
                      value={hosts}
                      spellCheck={false}
                      autoComplete="off"
                      autoCapitalize="none"
                      aria-invalid={!!parsed.error}
                      aria-describedby={
                        parsed.error ? "zapret-problem" : "zapret-size"
                      }
                      onChange={(e) => {
                        setHosts(e.target.value);
                        setNotice(false);
                        setApprove(false);
                      }}
                    />
                  </label>
                  {parsed.error ? (
                    <p role="alert" id="zapret-problem">
                      {t("Line")} {parsed.line} · {t(parsed.error)}
                    </p>
                  ) : (
                    <p id="zapret-size" className="static-wan-note">
                      {t("Domains")} · {number(parsed.entries.length)} / 128
                    </p>
                  )}
                  <button
                    type="button"
                    className="refresh-button"
                    disabled={
                      !listChanged ||
                      !!parsed.error ||
                      sameList ||
                      profileChanged
                    }
                    onClick={(e) => start("exceptions", e.currentTarget)}
                  >
                    {t("Review exclusions")}
                  </button>
                </div>
              </div>
            </fieldset>
            {dirty && (
              <div className="zapret-head">
                <p>
                  {t("Finish the current edit before changing other settings.")}
                </p>
                <button
                  type="button"
                  className="refresh-button"
                  disabled={busy}
                  onClick={() => leave("zapret", () => reset(state))}
                >
                  {t("Discard Zapret edits")}
                </button>
              </div>
            )}
            <p className="static-wan-note">
              {t(
                "Enabling changes forwarded traffic and starts Zapret at boot. Editing active settings restarts the service.",
              )}
            </p>
            {!switchOff && (
              <label className="zapret-agreement">
                <input
                  type="checkbox"
                  checked={approve}
                  disabled={locked || !state.compatible || dirty}
                  onChange={(e) => setApprove(e.target.checked)}
                />
                {t("I approve interception on this LAN and WAN.")}
              </label>
            )}
            <button
              className={switchOff ? "refresh-button" : "primary-button"}
              disabled={
                locked ||
                dirty ||
                (!switchOff && (!approve || !state.compatible))
              }
              type="button"
              onClick={(e) => start(enabledChange, e.currentTarget)}
            >
              {t(actions[enabledChange])}
            </button>
          </div>
          {review && (
            <section className="zapret-review" aria-label={t(actions[review])}>
              <strong>
                {ports} · {t(actions[review])}
              </strong>
              <p>{t(impact)}</p>
              {review === "profile" && (
                <p>
                  {state.profile} → {profile}
                </p>
              )}
              {review === "exceptions" && (
                <>
                  <p>
                    {t("Saved exclusions")} {number(state.exceptions.length)} →{" "}
                    {number(parsed.entries.length)}
                  </p>
                  {parsed.entries.length ? (
                    <ul>
                      {parsed.entries.map((e) => (
                        <li key={e}>
                          <bdi>{e}</bdi>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <strong>{t("This clears all saved exclusions.")}</strong>
                  )}
                </>
              )}
              <div className="static-wan-actions">
                <button
                  type="button"
                  className="refresh-button"
                  ref={cancel}
                  disabled={busy}
                  onClick={() => {
                    setReview(undefined);
                    requestAnimationFrame(() => opener.current?.focus());
                  }}
                >
                  {t("Back to editing")}
                </button>
                <button
                  type="button"
                  className="primary-button"
                  disabled={busy}
                  onClick={() => void apply()}
                >
                  {t(
                    review === "enable"
                      ? "Confirm start"
                      : review === "disable"
                        ? "Confirm stop"
                        : actions[review],
                  )}
                </button>
              </div>
            </section>
          )}
        </>
      )}
    </section>
  );
}
