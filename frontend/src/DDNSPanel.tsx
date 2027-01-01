import DraftForm from "./DraftForm";
import { useEffect, useRef, useState } from "react";
import { useSettings } from "./useSettings";
import { useLocale } from "./locale";
import {
  matches,
  validateProfile,
  validPanel,
  type Panel,
  type Row,
  type Profile,
} from "./ddnsProfile";
import "./ddnsPanel.css";
const providerErrors = new Set([
  "authentication_failed",
  "provider_rejected",
  "provider_transport_error",
  "provider_http_error",
  "provider_unavailable",
  "address_source_error",
  "rate_limited",
  "invalid_provider_response",
  "no_interface_address",
  "multiple_interface_addresses",
  "interface_unavailable",
  "state_write_failed",
]);
type Edit = { revision: string; row?: Row; remove: boolean };
function clearPasswords(form: HTMLFormElement) {
  for (const el of form.querySelectorAll<HTMLInputElement>(
    "input[type=password]",
  ))
    el.value = "";
}
export default function DDNSPanel({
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
  } = useSettings<Panel>("/api/ddns", validPanel);
  const [edit, setEdit] = useState<Edit>();
  const formRef = useRef<HTMLFieldSetElement | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const current = edit?.row;
  const conflict = !!edit && data?.revision !== edit.revision;
  const locked = stale || conflict || uncertain || busy;
  if (data?.manual && edit) setEdit(undefined);
  useEffect(() => {
    if (edit) {
      formRef.current
        ?.querySelector<HTMLInputElement>("input:not([readonly])")
        ?.focus();
    } else if (trigger.current) {
      trigger.current.focus();
      trigger.current = null;
    }
  }, [edit]);
  useEffect(() => {
    const form = formRef.current?.form;
    if ((conflict || stale) && form) clearPasswords(form);
  }, [conflict, stale]);
  function begin(button: HTMLButtonElement, row?: Row, remove = false) {
    if (!data || edit || data.manual || stale || busy) return;
    trigger.current = button;
    resetResult();
    setEdit({ revision: data.revision, row, remove });
  }
  async function save(form: HTMLFormElement) {
    if (!data || !edit || locked || reading || data.manual) return;
    const f = new FormData(form);
    clearPasswords(form);
    const field = (k: string) => String(f.get(k) ?? "").trim();
    const username = field("username"),
      password = String(f.get("key") ?? "");
    const id = current?.id || field("id"),
      device = field("device"),
      address_url = field("address_url");
    const profile: Profile | undefined = edit.remove
      ? undefined
      : {
          id,
          enabled: f.has("enabled"),
          record: field("record").toLowerCase().replace(/\.$/, ""),
          type: field("type"),
          provider: field("provider"),
          device,
          interface: address_url ? "" : device,
          endpoint: field("endpoint"),
          address_url,
          interval_seconds: Number(field("interval")),
          allow_private: f.has("private"),
        };
    if (profile) {
      const problem = validateProfile(
        profile,
        data.rows,
        current,
        username,
        password,
      );
      if (problem) {
        setMessage(problem);
        return;
      }
    }
    const credentials =
      username || password ? { username, password } : undefined;
    const configured =
      !!credentials ||
      (!!current?.configured && current.endpoint === profile?.endpoint);
    const done = await apply(
      {
        revision: edit.revision,
        profile: profile ?? { id },
        credentials,
        delete: edit.remove,
      },
      f.get("password"),
      false,
      (actual) => {
        const row = actual.rows.find((x) => x.id === id);
        return (
          !actual.manual &&
          actual.revision !== edit.revision &&
          (profile ? matches(row, profile, configured) : !row)
        );
      },
    );
    if (done) {
      setEdit(undefined);
      setMessage(
        edit.remove
          ? "Profile removed. The provider record remains."
          : "Profile saved. Check the provider result separately.",
      );
    }
  }
  const date = (v?: string) =>
    v && !v.startsWith("0001") && Number.isFinite(Date.parse(v))
      ? new Date(v).toLocaleString(language)
      : "—";
  return (
    <section
      className={"probe-panel" + (workstation ? " ddns-workspace" : "")}
      aria-label="DDNS"
    >
      <div className="dashboard-heading">
        <h2>
          DDNS{data && !data.manual ? " · " + data.rows.length + " / 6" : ""}
        </h2>
        <button
          type="button"
          className="refresh-button"
          data-ddns-refresh=""
          disabled={busy || reading}
          onClick={refresh}
        >
          {t("Refresh DDNS")}
        </button>
      </div>
      {stale ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !data || reading ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
      {data?.manual ? (
        <p>{t("Manual configuration is read-only.")}</p>
      ) : (
        data && (
          <>
            <p>
              {t(
                "Publish up to six DNS records. Only enabled profiles send requests.",
              )}
            </p>
            {!edit && message && (
              <p role="status" data-ddns-result="">
                {t(message)}
              </p>
            )}
            {!edit && data.rows.length < 6 && (
              <button
                type="button"
                data-add="ddns"
                disabled={busy || stale}
                onClick={(e) => begin(e.currentTarget)}
              >
                {t("Add record")}
              </button>
            )}
            {edit && (
              <DraftForm
                autoComplete="off"
                onSubmit={(e) => {
                  e.preventDefault();
                  void save(e.currentTarget);
                }}
              >
                <fieldset ref={formRef} disabled={locked}>
                  <legend>
                    {edit.remove ? t("Delete record") : t("DNS record")} ·{" "}
                    {current?.id ?? "DDNS"}
                  </legend>
                  {edit.remove ? (
                    <p>
                      {current?.record} · {current?.type}.{" "}
                      {t(
                        "Deleting the profile leaves the DNS record at the provider.",
                      )}
                    </p>
                  ) : (
                    <p>
                      {t(
                        "The first save starts the service and enables it on boot. Only enabled records are sent.",
                      )}
                    </p>
                  )}
                  {!edit.remove && (
                    <>
                      <div className="probe-editor">
                        <label>
                          {t("Profile ID")}
                          <input
                            name="id"
                            required
                            pattern="[a-z0-9][a-z0-9\-]*"
                            maxLength={63}
                            readOnly={!!current}
                            defaultValue={current?.id}
                          />
                        </label>
                        <label>
                          {t("Domain name")}
                          <input
                            name="record"
                            required
                            placeholder="router.example.org"
                            defaultValue={current?.record}
                          />
                        </label>
                        <label>
                          {t("Provider protocol")}
                          <select
                            name="provider"
                            defaultValue={current?.provider}
                          >
                            <option value="dyndns2">DynDNS2 · A (300 s)</option>
                            <option value="dual">
                              DynDNS2 · A / AAAA (60 s)
                            </option>
                          </select>
                        </label>
                        <label>
                          {t("Record type")}
                          <select name="type" defaultValue={current?.type}>
                            <option>A</option>
                            <option>AAAA</option>
                          </select>
                        </label>
                        <label>
                          {t("Update URL")}
                          <input
                            type="url"
                            required
                            name="endpoint"
                            placeholder="https://ddns.example.org/nic/update"
                            defaultValue={current?.endpoint}
                          />
                        </label>
                        <label>
                          {t("Outgoing interface")}
                          <input
                            required
                            name="device"
                            placeholder="enp1s0"
                            defaultValue={current?.device}
                          />
                        </label>
                        <label>
                          {t("External IP check URL (optional)")}
                          <input
                            name="address_url"
                            type="url"
                            placeholder="https://ip.example.org/ip"
                            defaultValue={current?.address_url}
                          />
                        </label>
                        <label>
                          {t("Interval (seconds)")}
                          <input
                            name="interval"
                            type="number"
                            min={60}
                            max={3600}
                            required
                            defaultValue={current?.interval_seconds ?? 300}
                          />
                        </label>
                        <label>
                          {t("Provider login")}
                          <input
                            name="username"
                            type="password"
                            autoComplete="new-password"
                            maxLength={128}
                          />
                        </label>
                        <label>
                          {t("Provider password")}
                          <input
                            name="key"
                            type="password"
                            autoComplete="new-password"
                            maxLength={512}
                          />
                        </label>
                      </div>
                      <p>
                        {t(
                          "Use dual stack only if supported. Leave the IP check URL empty to use the interface address.",
                        )}
                      </p>
                      {current?.configured && (
                        <p>
                          {t(
                            "Leave both credential fields empty to keep them for the same endpoint.",
                          )}
                        </p>
                      )}
                      <label>
                        <input
                          name="private"
                          type="checkbox"
                          defaultChecked={current?.allow_private}
                        />
                        {t("Allow publication of private addresses")}
                      </label>
                      <label>
                        <input
                          name="enabled"
                          type="checkbox"
                          defaultChecked={current?.enabled}
                        />
                        {t("Enable updates")}
                      </label>
                    </>
                  )}
                  <label>
                    {t("Administrator password")}
                    <input
                      type="password"
                      required
                      name="password"
                      autoComplete="current-password"
                    />
                  </label>
                </fieldset>
                {busy ? (
                  <p role="status">{t("Checking saved settings…")}</p>
                ) : message || conflict ? (
                  <p role="alert">
                    {t(message || "Settings changed. Reopen the editor.")}
                  </p>
                ) : null}
                <div className="dashboard-actions">
                  <button
                    className="primary-button"
                    type="submit"
                    disabled={locked || reading}
                  >
                    {edit.remove ? t("Delete") : t("Apply")}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setEdit(undefined);
                      resetResult();
                    }}
                  >
                    {t("Cancel")}
                  </button>
                </div>
              </DraftForm>
            )}
            <div className="probe-grid">
              {data.rows.map((r) => (
                <article key={r.id} data-ddns={r.id}>
                  <div className="dashboard-heading">
                    <strong>
                      {r.record} · {r.type}
                    </strong>
                    <span>{t(r.enabled ? "enabled" : "disabled")}</span>
                  </div>
                  <p>
                    {r.id} · {r.device} · {r.provider} · {r.interval_seconds}{" "}
                    {t("seconds")}
                  </p>
                  <p
                    className="ddns-provider"
                    data-result={stale ? "unavailable" : r.status.result}
                  >
                    {t("Provider result")} ·{" "}
                    {stale
                      ? t("Unavailable")
                      : r.status.error
                        ? t(
                            providerErrors.has(r.status.error)
                              ? r.status.error
                              : "Check the settings and try again.",
                          )
                        : t(r.status.result)}
                  </p>
                  {r.status.requires_restart && (
                    <p>
                      {t(
                        "Automatic updates paused. Check the provider response and credentials.",
                      )}
                    </p>
                  )}
                  <dl>
                    {[
                      [t("Last attempt"), date(r.status.checked_at)],
                      [t("Observed address"), r.status.observed_address ?? "—"],
                      [
                        t("Published address"),
                        r.status.published_address ?? "—",
                      ],
                      [t("Last update"), date(r.status.updated_at)],
                      [t("Next retry"), date(r.status.retry_at)],
                    ].map(([key, v]) => (
                      <div key={key}>
                        <dt>{key}</dt>
                        <dd>{v}</dd>
                      </div>
                    ))}
                  </dl>
                  <div className="dashboard-actions">
                    <button
                      type="button"
                      disabled={busy || stale || !!edit}
                      onClick={(e) => begin(e.currentTarget, r)}
                    >
                      {t("Edit")}
                    </button>
                    <button
                      type="button"
                      disabled={busy || stale || !!edit}
                      onClick={(e) => begin(e.currentTarget, r, true)}
                    >
                      {t("Delete")}
                    </button>
                  </div>
                </article>
              ))}
            </div>
          </>
        )
      )}
    </section>
  );
}
