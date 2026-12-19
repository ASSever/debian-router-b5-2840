import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useEffect, useState, type FormEvent } from "react";

const endpoint = "/api/network/lan/dns";

type Resolver = { hostname?: string; transport: string; fallback: string };
type DNSConfig = {
  resolver?: Resolver;
  primary: string;
  backup: string;
  router_only: boolean;
  records: { name: string; address: string }[];
};
type DNSStatus = {
  revision: string;
  health?: string;
  config: DNSConfig;
  managed: boolean;
};

async function readSettings(api: ApiRequest): Promise<DNSStatus> {
  const response = await api(endpoint, {
    timeoutMs: 8_000,
  });
  if (!response.ok) throw new Error("Could not load LAN DNS settings.");
  return response.json();
}

export default function LANDNSPanel() {
  const { t } = useLocale();
  const api = useApi();
  const [managed, setManaged] = useState<boolean>();
  const [revision, setRevision] = useState("");
  const [transport, setTransport] = useState("");
  const [hostname, setHostname] = useState("");
  const encrypted = transport === "dot" || transport === "doh";
  const [fallback, setFallback] = useState("closed");
  const [health, setHealth] = useState("");
  const [primary, setPrimary] = useState("");
  const [backup, setBackup] = useState("");
  const [routerOnly, setRouterOnly] = useState(false);
  const [records, setRecords] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  function fill(value: DNSStatus) {
    setManaged(value.managed);
    setRevision(value.revision);
    setHealth(value.health ?? "");
    setTransport(value.config.resolver?.transport ?? "");
    setHostname(value.config.resolver?.hostname ?? "");
    setFallback(value.config.resolver?.fallback ?? "closed");
    setPrimary(value.config.primary);
    setBackup(value.config.backup);
    setRouterOnly(value.config.router_only);
    setRecords(
      value.config.records
        .map(({ name, address }) => `${name} ${address}`)
        .join("\n"),
    );
  }

  useEffect(() => {
    let active = true;
    void readSettings(api)
      .then((value) => {
        if (active) fill(value);
      })
      .catch(() => {
        if (active) setMessage("Could not load LAN DNS settings.");
      });
    return () => {
      active = false;
    };
  }, [api]);

  async function update(action: "reload" | "save" | "clear") {
    setBusy(true);
    setMessage("");
    try {
      if (action === "reload") {
        fill(await readSettings(api));
        return;
      }
      let body: string | undefined;
      if (action === "save") {
        const entries = records
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => {
            const fields = line.split(/\s+/);
            if (fields.length !== 2)
              throw new Error("Enter one DNS name and address per line.");
            return { name: fields[0], address: fields[1] };
          });
        body = JSON.stringify({
          revision,
          ...(transport && {
            resolver: {
              transport,
              fallback,
              ...(encrypted && { hostname: hostname.trim().toLowerCase() }),
            },
          }),
          primary: primary.trim(),
          backup: backup.trim(),
          router_only: routerOnly,
          records: entries,
        });
      }
      const response = await api(
        action === "clear" ? endpoint + "/clear-cache" : endpoint,
        {
          method: action === "clear" ? "POST" : "PUT",
          timeoutMs: 20_000,
          ...(body && {
            body,
            headers: { "Content-Type": "application/json" },
          }),
        },
      );
      if (!response.ok) {
        const { error } = await response.json();
        if (error === "lan_dns_conflict")
          throw new Error("Refresh the changed DNS profile.");
        if (error === "invalid_lan_dns")
          throw new Error(
            "Check DNS names, addresses and upstreams. Use distinct upstreams and a primary before adding a backup.",
          );
        if (error === "network_change_pending")
          throw new Error("Finish the pending LAN or WAN change first.");
        throw new Error("Could not apply the DNS operation.");
      }
      if (action === "save") fill(await readSettings(api));
      setMessage(
        action === "clear" ? "DNS cache cleared." : "LAN DNS settings saved.",
      );
    } catch (error) {
      setMessage(knownMessage(error, "Could not update LAN DNS."));
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void update("save");
  }
  const disabled = busy || !managed;
  return (
    <form className="static-wan-form" onSubmit={submit}>
      <h3>{t("LAN DNS")}</h3>
      {managed === false && (
        <p className="static-wan-note">
          {t("Apply and confirm a LAN profile first.")}
        </p>
      )}
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("Forwarding mode")}
          <select
            value={transport}
            disabled={disabled}
            onChange={(e) => {
              setTransport(e.target.value);
              setFallback("closed");
            }}
          >
            <option value="">{t("Existing dnsmasq policy")}</option>
            <option value="udp">UDP + TCP</option>
            <option value="tcp">TCP</option>
            <option value="dot">DoT · TLS 853</option>
            <option value="doh">DoH · HTTPS 443 /dns-query</option>
          </select>
        </label>
        {encrypted && (
          <label className="static-wan-field">
            {t("TLS name (SNI), primary IP for bootstrap")}
            <input
              autoComplete="off"
              disabled={disabled}
              required
              maxLength={253}
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
            />
          </label>
        )}
        {transport && (
          <label className="static-wan-field">
            {t("On upstream failure")}
            <select
              value={fallback}
              disabled={disabled}
              onChange={(e) => setFallback(e.target.value)}
            >
              <option value="closed">
                {t("Return SERVFAIL (leave backup empty)")}
              </option>
              {encrypted ? (
                <option value="plaintext">
                  {t("Allow unencrypted DNS to the backup IP")}
                </option>
              ) : (
                <option value="secondary">{t("Try the backup IP")}</option>
              )}
            </select>
          </label>
        )}
        {health && (
          <p role="status">
            {t("Last upstream result")} · {t(health)}
          </p>
        )}
        {transport && (
          <p>{t("Enter numeric DNS addresses. System DNS stays separate.")}</p>
        )}
        <label className="static-wan-field">
          {t("Primary upstream IP")}
          <input
            value={primary}
            disabled={disabled}
            placeholder={transport ? undefined : t("System default")}
            onChange={(event) => setPrimary(event.target.value)}
            autoComplete="off"
          />
        </label>
        <label className="static-wan-field">
          {t("Backup upstream IP")}
          <input
            value={backup}
            disabled={disabled}
            onChange={(event) => setBackup(event.target.value)}
            autoComplete="off"
          />
        </label>
      </div>
      <label className="static-wan-field">
        {t("Local records, one DNS name and IP address per line (up to 24)")}
        <textarea
          rows={4}
          value={records}
          disabled={disabled}
          placeholder="nas.home.arpa 192.168.10.20"
          onChange={(event) => setRecords(event.target.value)}
        />
      </label>
      <label>
        <input
          type="checkbox"
          checked={routerOnly}
          disabled={disabled}
          onChange={(event) => setRouterOnly(event.target.checked)}
        />
        {t("Use router DNS only for routed TCP and UDP port 53")}
      </label>
      <div className="static-wan-actions">
        <button className="primary-button" type="submit" disabled={disabled}>
          {t("Save DNS settings")}
        </button>
        <button
          className="refresh-button"
          type="button"
          disabled={disabled}
          onClick={() => void update("clear")}
        >
          {t("Clear DNS cache")}
        </button>
        <button
          className="refresh-button"
          type="button"
          disabled={busy}
          onClick={() => void update("reload")}
        >
          {t("Refresh DNS settings")}
        </button>
      </div>
      {message && (
        <p
          className="static-wan-feedback"
          role={
            message === "DNS cache cleared." ||
            message === "LAN DNS settings saved."
              ? "status"
              : "alert"
          }
        >
          {t(message)}
        </p>
      )}
    </form>
  );
}
