import { useUnsaved } from "./drafts";
import { useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type State = {
  revision: string;
  lan: string;
  wan: string;
  profile: string;
  exceptions: string[];
  active: boolean;
  enabled: boolean;
  compatible: boolean;
  queued: boolean;
  packets: number;
};
const errors: Record<string, string> = {
  zapret_changed: "Zapret changed. Reload before editing.",
  zapret_busy: "Another configuration change is running.",
  zapret_invalid: "Check the profile and the list of unique domains.",
  zapret_incompatible: "Check the managed interfaces and forwarding rules.",
  zapret_rolled_back: "Change failed. The previous Zapret state was restored.",
  zapret_rollback_failed:
    "Recovery failed. Check the service from the console.",
};
export default function ZapretPanel() {
  const api = useApi();
  const { t } = useLocale();
  const [state, setState] = useState<State>();
  const [profile, setProfile] = useState("");
  const [hosts, setHosts] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState(false);
  const [confirm, setConfirm] = useState(false);
  async function run(action = "status", values: Record<string, unknown> = {}) {
    setBusy(true);
    setError("");
    setNotice(false);
    setConfirm(false);
    try {
      const res = await api(
        "/api/zapret/" + action,
        action === "status"
          ? {}
          : {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              timeoutMs: 22000,
              body: JSON.stringify({ revision: state?.revision, ...values }),
            },
      );
      const data = await res.json();
      if (!res.ok) {
        setError(errors[data.error] ?? "Zapret status unavailable.");
        return;
      }
      setState(data);
      setProfile(data.profile);
      setHosts(data.exceptions.join("\n"));
      setNotice(action !== "status");
    } catch {
      setError("Zapret status unavailable.");
    } finally {
      setBusy(false);
    }
  }
  const entries = hosts
    .split("\n")
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
  const bad =
    entries.length > 128 ||
    new Set(entries).size !== entries.length ||
    entries.some(
      (h) =>
        !/^\^?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(
          h,
        ),
    );
  const dirty = state && hosts !== state.exceptions.join("\n");
  useUnsaved(
    !!state &&
      (profile !== state.profile ||
        hosts.trim() !== state.exceptions.join("\n").trim()),
  );
  return (
    <section className="static-wan-form" aria-labelledby="zapret-title">
      <h3 id="zapret-title">Zapret</h3>
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => void run()}
      >
        {t("Reload Zapret status")}
      </button>
      {busy && <p role="status">{t("Checking Zapret…")}</p>}
      {error && <p role="alert">{t(error)}</p>}
      {notice && <p role="status">{t("Zapret change verified.")}</p>}
      {state && (
        <>
          <p>
            {state.lan} → {state.wan} · {state.profile} ·{" "}
            {t(state.active ? "Running" : "Stopped")} ·{" "}
            {t(state.enabled ? "Starts at boot" : "Boot start disabled")}
          </p>
          <p>
            {t("Queue 62232")} ·{" "}
            {t(state.queued ? "Connected" : "Disconnected")} · {state.packets}{" "}
            {t("queued packets")}
          </p>
          {!state.compatible && (
            <p role="alert">{t(errors.zapret_incompatible)}</p>
          )}
          <fieldset
            className="static-wan-form proxy-fields"
            disabled={busy || !!error}
          >
            <legend>{t("Zapret settings")}</legend>
            <label className="static-wan-field">
              {t("Traffic profile")}
              <select
                value={profile}
                disabled={!state.compatible || dirty}
                onChange={(e) => {
                  setProfile(e.target.value);
                  setNotice(false);
                }}
              >
                <option value="alt11">ALT11 · TCP + UDP</option>
                <option value="alt11-tcp">ALT11 · TCP</option>
              </select>
            </label>
            <button
              type="button"
              className="refresh-button"
              disabled={!state.compatible || profile === state.profile || dirty}
              onClick={() => void run("profile", { profile })}
            >
              {t("Apply traffic profile")}
            </button>
            <label className="static-wan-field">
              {t("Excluded domains, one per line. Prefix ^ for an exact name.")}
              <textarea
                rows={4}
                maxLength={8192}
                disabled={!state.compatible || profile !== state.profile}
                value={hosts}
                onChange={(e) => {
                  setHosts(e.target.value);
                  setNotice(false);
                }}
              />
            </label>
            {bad && <p role="alert">{t(errors.zapret_invalid)}</p>}
            <button
              type="button"
              className="refresh-button"
              disabled={
                !state.compatible || !dirty || bad || profile !== state.profile
              }
              onClick={() =>
                void run(
                  "exceptions",
                  entries.length ? { exceptions: entries } : { clear: true },
                )
              }
            >
              {t("Save exclusions")}
            </button>
            <p className="static-wan-note">
              {t(
                "Enabling changes forwarded traffic and starts Zapret at boot. Editing active settings restarts the service.",
              )}
            </p>
            {state.active || state.enabled ? (
              <button
                type="button"
                className="refresh-button"
                onClick={() => void run("disable")}
              >
                {t("Disable Zapret")}
              </button>
            ) : (
              <>
                <label>
                  <input
                    type="checkbox"
                    checked={confirm}
                    disabled={!state.compatible}
                    onChange={(e) => setConfirm(e.target.checked)}
                  />
                  {t("I approve interception on this LAN and WAN.")}
                </label>
                <button
                  type="button"
                  className="primary-button"
                  disabled={
                    !state.compatible ||
                    !confirm ||
                    dirty ||
                    profile !== state.profile
                  }
                  onClick={() => void run("enable")}
                >
                  {t("Enable Zapret")}
                </button>
              </>
            )}
          </fieldset>
        </>
      )}
    </section>
  );
}
