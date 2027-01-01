import { useState, useRef, useEffect } from "react";
import DraftForm from "./DraftForm";
import { useSettings } from "./useSettings";
import { useLocale } from "./locale";
import {
  type Data,
  validPanel,
  sameProfile,
  validateSettings,
} from "./mqttProfile";
import "./mqttPanel.css";

function clearPasswords(form: HTMLFormElement) {
  for (const el of form.querySelectorAll<HTMLInputElement>(
    "input[type=password]",
  ))
    el.value = "";
}
const tested = "Connection verified. No settings saved.";
export default function MQTTPanel({
  workstation = false,
}: {
  workstation?: boolean;
}) {
  const { t, language } = useLocale();
  const {
    data,
    stale,
    busy,
    message,
    apply,
    setMessage,
    reading,
    refresh,
    uncertain,
    resetResult,
  } = useSettings<Data>("/api/mqtt", validPanel);
  const [draft, setDraft] = useState<Data>();
  const editor = useRef<HTMLFieldSetElement>(null);
  const edit = useRef<HTMLButtonElement>(null);
  const returning = useRef(false);
  const conflict = !!draft && draft.revision !== data?.revision;
  const locked = busy || stale || conflict || uncertain;
  const s = draft?.settings,
    active = data?.settings;
  if (data?.manual && draft) setDraft(undefined);
  useEffect(() => {
    if (draft) editor.current?.querySelector("input")?.focus();
    else if (returning.current) {
      edit.current?.focus();
      returning.current = false;
    }
  }, [draft]);
  useEffect(() => {
    const form = editor.current?.form;
    if (form && (conflict || stale)) clearPasswords(form);
  }, [conflict, stale]);
  async function send(form: HTMLFormElement, test: boolean) {
    if (!draft || !s || locked || reading || data?.manual) return;
    const f = new FormData(form);
    clearPasswords(form);
    const field = (k: string) => String(f.get(k) ?? "").trim();
    const settings = {
      broker: field("broker"),
      client_id: field("client_id"),
      topic_prefix: field("topic_prefix"),
      interval_seconds: Number(field("interval")),
      ca: field("ca") === s.ca.trim() ? s.ca : field("ca"),
      plain_lan: f.has("plain"),
      enabled: f.has("enabled"),
      home_assistant_discovery: f.has("discovery"),
    };

    const username = field("username"),
      password = String(f.get("key") ?? "");
    const problem = validateSettings(settings);
    if (problem) {
      setMessage(problem);
      return;
    }
    const needPair =
      !draft.configured || settings.broker !== s.broker || settings.ca !== s.ca;
    if ((needPair || username || password) && (!username || !password)) {
      setMessage("Enter both broker credentials for this endpoint.");
      return;
    }
    const credentials = username ? { username, password } : undefined;
    const ok = await apply(
      { revision: draft.revision, settings, credentials, test },
      f.get("password"),
      test,
      (result, source) => {
        if (result.manual || result.tested !== (test && source === "write"))
          return false;
        return test
          ? result.revision === draft.revision &&
              result.configured === draft.configured &&
              sameProfile(s, result.settings)
          : result.configured &&
              result.revision !== draft.revision &&
              sameProfile(settings, result.settings);
      },
    );
    if (ok && !test) {
      setDraft(undefined);
      setMessage("Profile saved. Check publication separately.");
    }
  }
  const status = stale ? "stale" : data?.state;
  return (
    <section
      className={workstation ? "probe-panel mqtt-workspace" : "probe-panel"}
      aria-label="MQTT"
    >
      <div className="dashboard-heading">
        <h2>MQTT · Home Assistant</h2>
        <button
          data-mqtt-refresh=""
          disabled={busy || reading}
          onClick={refresh}
        >
          {t(reading ? "Refreshing…" : "Refresh MQTT")}
        </button>
      </div>
      {stale ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !data ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
      {data?.manual ? (
        <p>{t("Manual configuration is read-only.")}</p>
      ) : (
        data &&
        active && (
          <>
            <div className="probe-grid">
              <article>
                <strong>{t("Broker settings")}</strong>
                <p>
                  {active.broker ? (
                    <code>{active.broker}</code>
                  ) : (
                    t("No broker configured")
                  )}
                </p>
                <dl>
                  <div>
                    <dt>{t("Client ID")}</dt>
                    <dd>
                      <code>{active.client_id}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>{t("Interval (seconds)")}</dt>
                    <dd>{active.interval_seconds}</dd>
                  </div>
                  <div>
                    <dt>Discovery</dt>
                    <dd>{t(active.home_assistant_discovery ? "Yes" : "No")}</dd>
                  </div>
                  {data.configured && (
                    <div>
                      <dt>TLS</dt>
                      <dd>{t(active.plain_lan ? "No" : "Yes")}</dd>
                    </div>
                  )}
                </dl>
                <button
                  ref={edit}
                  data-edit="mqtt"
                  hidden={!!draft}
                  disabled={stale || busy || reading}
                  onClick={() => {
                    returning.current = true;
                    resetResult();
                    setDraft(data);
                  }}
                >
                  {t("Edit")}
                </button>
              </article>
              <article data-mqtt={status}>
                <strong>{t("Status publication")}</strong>
                <p role="status" className="mqtt-state">
                  {stale ? t("Status unavailable") : t(data.state)}
                </p>
                <dl>
                  <div>
                    <dt>{t("Last publication")}</dt>
                    <dd>
                      {data.published ? (
                        <time dateTime={data.published}>
                          {new Date(data.published).toLocaleString(language)}
                        </time>
                      ) : (
                        t("No publication confirmed")
                      )}
                    </dd>
                  </div>
                  {data.configured && (
                    <>
                      <div>
                        <dt>{t("Status topic")}</dt>
                        <dd>
                          <code>{active.topic_prefix}/status</code>
                        </dd>
                      </div>
                      <div>
                        <dt>{t("Availability topic")}</dt>
                        <dd>
                          <code>{active.topic_prefix}/availability</code>
                        </dd>
                      </div>
                    </>
                  )}
                </dl>
                <p>
                  {t(
                    "A broker acknowledgement does not confirm processing by Home Assistant.",
                  )}
                </p>
              </article>
            </div>
            {draft && s && (
              <DraftForm
                autoComplete="off"
                onChange={() => {
                  if (!uncertain && message) setMessage("");
                }}
                onSubmit={(e) => {
                  e.preventDefault();
                  void send(
                    e.currentTarget,
                    (e.nativeEvent as SubmitEvent).submitter?.getAttribute(
                      "value",
                    ) !== "save",
                  );
                }}
              >
                <fieldset ref={editor} disabled={locked}>
                  <legend>{t("Broker settings")}</legend>
                  <div className="probe-editor">
                    <label>
                      {t("Broker URI")}
                      <input
                        name="broker"
                        required
                        maxLength={280}
                        placeholder="mqtts://broker.example.org:8883"
                        defaultValue={s.broker}
                      />
                    </label>
                    <label>
                      {t("Client ID")}
                      <input
                        name="client_id"
                        required
                        maxLength={23}
                        defaultValue={s.client_id}
                      />
                    </label>
                    <label>
                      {t("Topic prefix")}
                      <input
                        name="topic_prefix"
                        required
                        maxLength={128}
                        defaultValue={s.topic_prefix}
                      />
                    </label>
                    <label>
                      {t("Interval (seconds)")}
                      <input
                        type="number"
                        min={5}
                        max={3600}
                        required
                        name="interval"
                        defaultValue={s.interval_seconds}
                      />
                    </label>
                    <label>
                      {t("Broker username")}
                      <input
                        name="username"
                        type="password"
                        maxLength={128}
                        autoComplete="new-password"
                      />
                    </label>
                    <label>
                      {t("Broker password")}
                      <input
                        name="key"
                        type="password"
                        maxLength={512}
                        autoComplete="new-password"
                      />
                    </label>
                  </div>
                  {draft.configured && (
                    <p>
                      {t(
                        "Leave both credential fields empty to keep them for the same endpoint.",
                      )}
                    </p>
                  )}
                  <label>
                    {t("Trusted CA certificate (PEM, optional)")}
                    <textarea
                      name="ca"
                      rows={4}
                      maxLength={4096}
                      defaultValue={s.ca}
                    />
                  </label>
                  <p>
                    {t(
                      "Use TLS on port 8883 or 8884. A new broker or CA requires fresh credentials.",
                    )}
                  </p>
                  <label>
                    <input
                      type="checkbox"
                      name="plain"
                      defaultChecked={s.plain_lan}
                    />
                    {t(
                      "Allow unencrypted MQTT to a private IP on port 1883. Anyone monitoring this link can read the password.",
                    )}
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      name="discovery"
                      defaultChecked={s.home_assistant_discovery}
                    />
                    Home Assistant Discovery
                  </label>
                  <p>
                    {t(
                      "Keep the client ID stable to preserve the same five entities.",
                    )}
                  </p>
                  <label>
                    <input
                      type="checkbox"
                      name="enabled"
                      defaultChecked={s.enabled}
                    />
                    {t("Publish router status")}
                  </label>
                  <label>
                    {t("Administrator password")}
                    <input
                      name="password"
                      type="password"
                      required
                      autoComplete="current-password"
                    />
                  </label>
                  <p>
                    {t(
                      "The connection test uses a temporary client ID and publishes nothing. Re-enter passwords before saving.",
                    )}
                  </p>
                </fieldset>
                {conflict && (
                  <p role="alert">
                    {t("Settings changed. Reopen the editor.")}
                  </p>
                )}
                {message && (
                  <p role={message === tested ? "status" : "alert"}>
                    {t(message)}
                  </p>
                )}
                <div className="dashboard-actions">
                  <button
                    type="submit"
                    value="test"
                    disabled={locked || reading}
                  >
                    {t("Test connection")}
                  </button>
                  <button
                    type="submit"
                    className="primary-button"
                    value="save"
                    disabled={locked || reading}
                  >
                    {t("Apply")}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setDraft(undefined);
                      resetResult();
                    }}
                  >
                    {t("Cancel")}
                  </button>
                </div>
              </DraftForm>
            )}
            {!draft && message && (
              <p data-mqtt-result="" role="status">
                {t(message)}
              </p>
            )}
          </>
        )
      )}
    </section>
  );
}
