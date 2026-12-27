import DraftForm from "./DraftForm";
import { useState } from "react";
import { useSettings } from "./useSettings";
import { useLocale } from "./locale";

type Row = {
  id: string;
  enabled: boolean;
  type: string;
  provider: string;
  endpoint: string;
  record: string;
  device: string;
  address_url: string;
  interval_seconds: number;
  allow_private: boolean;
  configured: boolean;
  status: {
    result: string;
    error?: string;
    checked_at: string;
    published_address?: string;
    updated_at?: string;
    retry_at?: string;
  };
};
type Panel = { revision: string; rows: Row[]; manual: boolean };
type Edit = { revision: string; row?: Row; remove: boolean };

export default function DDNSPanel() {
  const { t } = useLocale();
  const { data, stale, busy, message, apply, setMessage } =
    useSettings<Panel>("/api/ddns");
  const [edit, setEdit] = useState<Edit>();
  const current = edit?.row;
  function begin(row?: Row, remove = false) {
    if (!data) return;
    setMessage("");
    setEdit({ revision: data.revision, row, remove });
  }
  async function save(form: HTMLFormElement) {
    if (!edit) return;
    const f = new FormData(form);
    const field = (k: string) => String(f.get(k) ?? "").trim();
    const device = field("device"),
      address_url = field("address_url");
    const profile = edit.remove
      ? { id: current?.id }
      : {
          id: current?.id || field("id"),
          enabled: f.has("enabled"),
          record: field("record").toLowerCase(),
          type: field("type"),
          provider: field("provider"),
          device,
          interface: address_url ? "" : device,
          endpoint: field("endpoint"),
          address_url,
          interval_seconds: Number(field("interval")),
          allow_private: f.has("private"),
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
      await apply(
        { revision: edit.revision, profile, credentials, delete: edit.remove },
        f.get("password"),
      )
    )
      setEdit(undefined);
  }
  const date = (v?: string) =>
    v && !v.startsWith("0001") ? new Date(v).toLocaleString() : "—";
  return (
    <section className="probe-panel" aria-label="DDNS">
      <h2>DDNS</h2>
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
            <p>
              {t(
                "Publish up to six DNS records. Only enabled profiles send requests.",
              )}
            </p>
            <div className="probe-grid">
              {data.rows.map((r) => (
                <article key={r.id} data-ddns={r.id}>
                  <strong>
                    {r.record} · {r.type}
                  </strong>
                  <p>
                    {r.id} · {r.device} · {t(r.status.result)}{" "}
                    {r.status.error && t(r.status.error)}
                  </p>
                  <dl>
                    {[
                      [t("Last attempt"), date(r.status.checked_at)],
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
                      disabled={busy || stale || !!edit}
                      onClick={() => begin(r)}
                    >
                      {t("Edit")}
                    </button>
                    <button
                      disabled={busy || stale || !!edit}
                      onClick={() => begin(r, true)}
                    >
                      {t("Delete")}
                    </button>
                  </div>
                </article>
              ))}
            </div>
            {!edit && data.rows.length < 6 && (
              <button
                data-add="ddns"
                disabled={busy || stale}
                onClick={() => begin()}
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
                <fieldset disabled={busy || stale}>
                  <legend>
                    {edit.remove ? t("Delete record") : t("DNS record")} ·{" "}
                    {current?.id ?? "DDNS"}
                  </legend>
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
                  <div className="dashboard-actions">
                    <button className="primary-button" type="submit">
                      {edit.remove ? t("Delete") : t("Apply")}
                    </button>
                    <button type="button" onClick={() => setEdit(undefined)}>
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
