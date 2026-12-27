import DraftForm from "./DraftForm";
import { useState } from "react";
import { useSettings } from "./useSettings";
import { useLocale } from "./locale";

type Settings = {
  broker: string;
  client_id: string;
  topic_prefix: string;
  interval_seconds: number;
  ca: string;
  enabled: boolean;
  plain_lan: boolean;
  home_assistant_discovery: boolean;
};
type Data = {
  settings: Settings;
  revision: string;
  state: string;
  published?: string;
  manual: boolean;
  configured: boolean;
};

export default function MQTTPanel() {
  const { t } = useLocale();
  const { data, stale, busy, message, apply, setMessage } =
    useSettings<Data>("/api/mqtt");
  const [draft, setDraft] = useState<Data>();
  const s = draft?.settings;
  async function send(form: HTMLFormElement, test: boolean) {
    if (!draft) return;
    const f = new FormData(form);
    const field = (k: string) => String(f.get(k) ?? "").trim();
    const settings = {
      broker: field("broker"),
      client_id: field("client_id"),
      topic_prefix: field("topic_prefix"),
      interval_seconds: Number(field("interval")),
      ca: field("ca"),
      plain_lan: f.has("plain"),
      enabled: f.has("enabled"),
      home_assistant_discovery: f.has("discovery"),
    };
    const credentials =
      field("username") || f.get("key")
        ? { username: field("username"), password: f.get("key") }
        : undefined;
    for (const el of form.querySelectorAll<HTMLInputElement>(
      "input[type=password]",
    ))
      el.value = "";
    if (
      (await apply(
        { revision: draft.revision, settings, credentials, test },
        f.get("password"),
        test,
      )) &&
      !test
    )
      setDraft(undefined);
  }
  return (
    <section className="probe-panel" aria-label="MQTT">
      <h2>MQTT · Home Assistant</h2>
      {stale ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !data ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
      {data?.manual ? (
        <p>{t("Manual configuration is read-only.")}</p>
      ) : (
        data && (
          <>
            <div className="probe-grid">
              <article data-mqtt={data.state}>
                <strong>{t(data.state)}</strong>
                <p>{data.settings.broker || t("No broker configured")}</p>
                <dl>
                  <div>
                    <dt>{t("Last publication")}</dt>
                    <dd>
                      {data.published
                        ? new Date(data.published).toLocaleString()
                        : "—"}
                    </dd>
                  </div>
                  <div>
                    <dt>Discovery</dt>
                    <dd>
                      {data.settings.home_assistant_discovery
                        ? t("Yes")
                        : t("No")}
                    </dd>
                  </div>
                </dl>
                {!draft && (
                  <button
                    disabled={stale || busy}
                    data-edit="mqtt"
                    onClick={() => {
                      setMessage("");
                      setDraft(data);
                    }}
                  >
                    {t("Edit")}
                  </button>
                )}
              </article>
            </div>
            {draft && s && (
              <DraftForm
                autoComplete="off"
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
                <fieldset disabled={busy || stale}>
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
                        required={!draft.configured}
                      />
                    </label>
                    <label>
                      {t("Broker password")}
                      <input
                        name="key"
                        type="password"
                        maxLength={512}
                        autoComplete="new-password"
                        required={!draft.configured}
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
                  <div className="dashboard-actions">
                    <button type="submit" value="test">
                      {t("Test connection")}
                    </button>
                    <button
                      type="submit"
                      className="primary-button"
                      value="save"
                    >
                      {t("Apply")}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setDraft(undefined);
                        setMessage("");
                      }}
                    >
                      {t("Cancel")}
                    </button>
                  </div>
                </fieldset>
              </DraftForm>
            )}
          </>
        )
      )}
      {message && <p role="status">{t(message)}</p>}
    </section>
  );
}
