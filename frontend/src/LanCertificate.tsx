import DraftForm from "./DraftForm";
import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";

type Certificate = {
  name: string;
  fingerprint: string;
  expires: string;
  expired: boolean;
  original: boolean;
  staged: string;
  invalid: boolean;
  revision: string;
  deadline?: string;
  https443: boolean;
  https8443: boolean;
  ipv6: boolean;
};
const endpoint = "/api/lan-tls";
export default function LanCertificate() {
  const api = useApi(),
    { t } = useLocale();
  const [data, setData] = useState<Certificate>();
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const r = await api(endpoint, { signal: controller.signal });
        await requireOK(r);
        const info: Certificate = await r.json();
        if (!controller.signal.aborted) {
          setData(info);
          setError("");
        }
      } catch {
        if (!controller.signal.aborted) {
          setData(undefined);
          setError("LAN certificate unavailable.");
        }
      }
    })();
    return () => controller.abort();
  }, [api, reload]);
  useEffect(() => {
    if (!data?.deadline) return;
    const timer = setTimeout(
      () => setReload((x) => x + 1),
      Math.max(1000, Date.parse(data.deadline) - Date.now() + 500),
    );
    return () => clearTimeout(timer);
  }, [data]);
  async function apply(form: HTMLFormElement) {
    if (!data || busy) return;
    const f = new FormData(form);
    const body = jsonBody({
      action: f.get("action"),
      password: f.get("password"),
      fingerprint: f.get("fingerprint") ?? "",
      confirm: f.has("confirm"),
      revision: data.revision,
    });
    form.reset();
    setBusy(true);
    setError("");
    try {
      const r = await api(endpoint, { method: "POST", ...body });
      await requireOK(r);
      setData(await r.json());
    } catch {
      setError(
        "Change not confirmed. Refresh via the trusted address or SSH tunnel.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="probe-panel" data-lan-cert="">
      <h2>{t("LAN certificate")}</h2>
      <p>
        {t(
          "Compare SHA-256 with the console before trusting the public certificate. Never enter a password after a browser warning.",
        )}
      </p>
      <button
        type="button"
        disabled={busy}
        onClick={() => setReload((x) => x + 1)}
      >
        {t("Refresh")}
      </button>
      {error && <p role="alert">{t(error)}</p>}
      {!data && !error && <p>{t("Loading…")}</p>}
      {data && (
        <>
          <p>
            {data.name} · 8443 {t(data.https8443 ? "Active" : "Unavailable")} ·
            443 {t(data.https443 ? "Active" : "Unavailable")} · IPv6 (8443){" "}
            {t(data.ipv6 ? "Active" : "Unavailable")}
          </p>
          <p>
            {t("Valid until")}{" "}
            <time>{new Date(data.expires).toLocaleString()}</time>
          </p>
          {data.expired && <p role="alert">{t("Expired certificate")}</p>}
          <p>
            SHA-256{" "}
            <code style={{ overflowWrap: "anywhere" }} data-fingerprint="">
              {data.fingerprint}
            </code>
          </p>
          <a href="/api/lan-tls/certificate" download="router-lan.crt">
            {t("Download public certificate")}
          </a>
          {data.invalid && (
            <p role="alert">
              {t(
                "Certificate validation failed. Check the active fingerprint.",
              )}
            </p>
          )}
          {data.staged && (
            <p>
              {t("Staged certificate")}{" "}
              <code style={{ overflowWrap: "anywhere" }}>{data.staged}</code>
            </p>
          )}
          {data.deadline && (
            <p role="alert">
              {t(
                "Open a new trusted LAN connection and confirm before automatic rollback at",
              )}{" "}
              {new Date(data.deadline).toLocaleTimeString()}
            </p>
          )}
          {(data.deadline ||
            !data.original ||
            (data.staged && data.staged !== data.fingerprint)) && (
            <DraftForm
              key={data.revision}
              onSubmit={(e) => {
                e.preventDefault();
                void apply(e.currentTarget);
              }}
            >
              <p>
                {t(
                  "Changing the certificate can interrupt access. Keep the SSH tunnel open.",
                )}
              </p>
              <fieldset disabled={busy}>
                <label>
                  {t("Certificate operation")}
                  <select name="action">
                    {data.deadline ? (
                      <>
                        <option value="cancel">{t("Cancel trial")}</option>
                        <option value="confirm">
                          {t("Confirm new certificate")}
                        </option>
                      </>
                    ) : (
                      <>
                        {data.staged && data.staged !== data.fingerprint && (
                          <option value="import">
                            {t("Try staged certificate")}
                          </option>
                        )}
                        {!data.original && (
                          <option value="original">
                            {t("Try original certificate")}
                          </option>
                        )}
                      </>
                    )}
                  </select>
                </label>
                {data.deadline && (
                  <label>
                    {t(
                      "For confirmation only, enter the SHA-256 verified independently via SSH.",
                    )}
                    <input
                      name="fingerprint"
                      autoComplete="off"
                      maxLength={95}
                    />
                  </label>
                )}
                <label>
                  {t("Administrator password")}
                  <input
                    type="password"
                    autoComplete="current-password"
                    name="password"
                    required
                  />
                </label>
                <label>
                  <input type="checkbox" name="confirm" required />
                  {t("I confirm this operation")}
                </label>
                <button type="submit">{t("Apply")}</button>
              </fieldset>
            </DraftForm>
          )}
        </>
      )}
    </section>
  );
}
