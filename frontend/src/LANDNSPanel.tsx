import { useDraftBaseline, useUnsaved } from "./drafts";
import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useEffect, useState, type FormEvent } from "react";

const endpoint = "/api/network/lan/dns";

type Rule = {
  suffix: string;
  server: string;
  segment?: string;
  hostname?: string;
};
type DNSFilter = { allow: string[]; block: string[]; scopes: string[] };
function lines(raw: string) {
  return raw
    .split("\n")
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
}
type Resolver = {
  filter?: DNSFilter;
  dnssec?: boolean;
  rules?: Rule[];
  hostname?: string;
  transport: string;
  fallback: string;
};
type DNSConfig = {
  resolver?: Resolver;
  primary: string;
  backup: string;
  router_only: boolean;
  records: { name: string; address: string }[];
};
type DNSStatus = {
  blocked: number;
  forwarded: number;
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
  const [dnssec, setDNSSEC] = useState(false);
  const [savedDNSSEC, setSavedDNSSEC] = useState(false);
  const [split, setSplit] = useState("");
  const [probe, setProbe] = useState("");
  const [result, setResult] = useState("");
  const [filter, setFilter] = useState(false);
  const [allow, setAllow] = useState("");
  const [block, setBlock] = useState("");
  const [scopes, setScopes] = useState("");
  const [url, setUrl] = useState("");
  const [digest, setDigest] = useState("");
  const [target, setTarget] = useState("block");
  const [counts, setCounts] = useState([0, 0]);
  const [health, setHealth] = useState("");
  const [primary, setPrimary] = useState("");
  const [backup, setBackup] = useState("");
  const [routerOnly, setRouterOnly] = useState(false);
  const [records, setRecords] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  useDraftBaseline(
    managed !== undefined,
    {
      transport,
      hostname,
      fallback,
      dnssec,
      split,
      filter,
      allow,
      block,
      scopes,
      primary,
      backup,
      routerOnly,
      records,
    },
    revision,
  );
  useUnsaved(!!url.trim() || !!digest.trim());

  function fill(value: DNSStatus) {
    setManaged(value.managed);
    const policy = value.config.resolver?.filter;
    setFilter(!!policy);
    setAllow(policy?.allow?.join("\n") ?? "");
    setBlock(policy?.block?.join("\n") ?? "");
    setScopes(policy?.scopes?.join("\n") ?? "");
    setCounts([value.blocked, value.forwarded]);
    setDNSSEC(!!value.config.resolver?.dnssec);
    setSavedDNSSEC(!!value.config.resolver?.dnssec);
    setResult("");
    setSplit(
      (value.config.resolver?.rules ?? [])
        .map((r) =>
          [r.suffix, r.server, r.segment ?? "-", r.hostname ?? ""]
            .join(" ")
            .trim(),
        )
        .join("\n"),
    );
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

  async function update(
    action: "preview" | "probe" | "reload" | "save" | "clear",
  ) {
    setBusy(true);
    setMessage("");
    try {
      if (action === "preview") {
        const response = await api(endpoint + "/list-preview", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: url.trim(),
            sha256: digest.trim().toLowerCase(),
          }),
          timeoutMs: 15000,
        });
        if (!response.ok)
          throw new Error("Check the HTTPS source, SHA-256 and list format.");
        const names: string[] = (await response.json()).names;
        (target === "allow" ? setAllow : setBlock)(names.join("\n"));
        setUrl("");
        setDigest("");
        setMessage("Review the imported list before saving.");
        return;
      }
      if (action === "probe") {
        setResult("");
        const res = await api(endpoint + "/probe", {
          method: "POST",
          body: JSON.stringify({ name: probe.trim().toLowerCase(), revision }),
          headers: { "Content-Type": "application/json" },
          timeoutMs: 10000,
        });
        if (res.status === 409)
          throw new Error("Refresh the changed DNS profile.");
        if (!res.ok) throw new Error("DNSSEC check failed.");
        setResult((await res.json()).validation);
        return;
      }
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
        const rules = transport
          ? split
              .trim()
              .split("\n")
              .filter((l) => l.trim())
              .map((line) => {
                const [suffix, server, segment, host, extra] = line
                  .trim()
                  .toLowerCase()
                  .split(/\s+/);
                if (!server || extra || encrypted !== !!host)
                  throw new Error("Check split DNS rules.");
                return {
                  suffix,
                  server,
                  ...(segment && segment !== "-" && { segment }),
                  ...(host && { hostname: host }),
                };
              })
          : [];
        body = JSON.stringify({
          revision,
          ...(transport && {
            resolver: {
              transport,
              fallback,
              ...(dnssec && { dnssec }),
              ...(filter && {
                filter: {
                  allow: lines(allow),
                  block: lines(block),
                  scopes: lines(scopes),
                },
              }),
              ...(rules.length > 0 && { rules }),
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
        {transport && (
          <>
            {t(
              "Split DNS rules (suffix, IP, client CIDR or -, TLS name for DoT/DoH)",
            )}
            <textarea
              rows={3}
              disabled={disabled}
              value={split}
              onChange={(e) => setSplit(e.target.value)}
              placeholder={
                encrypted
                  ? "lab.internal 192.0.2.53 - dns.example.test"
                  : "lab.internal 192.0.2.53 -"
              }
            />
          </>
        )}
      </label>
      {transport && (
        <label>
          <input
            type="checkbox"
            checked={dnssec}
            disabled={disabled}
            onChange={(e) => setDNSSEC(e.target.checked)}
          />
          {t("Validate DNSSEC with Debian trust anchors and system time")}
        </label>
      )}
      {transport && (
        <fieldset disabled={disabled}>
          <legend>{t("DNS filter")}</legend>
          <label>
            <input
              type="checkbox"
              checked={filter}
              onChange={(e) => setFilter(e.target.checked)}
            />
            {t("Apply lists on save")}
          </label>
          <p>
            {t(
              "Port 53 rules do not stop external DoH or DoT. ECH can hide the server name.",
            )}
          </p>
          <p>
            {t("Worker counters (blocked / forwarded)")} · {counts.join(" / ")}
          </p>
          {filter && (
            <>
              <p>
                {t(
                  "One domain per line, up to 4096 per list. Allow takes priority. No query history.",
                )}
              </p>
              <div className="static-wan-fields">
                <label className="static-wan-field">
                  {t("Block domains")}
                  <textarea
                    rows={5}
                    value={block}
                    onChange={(e) => setBlock(e.target.value)}
                  />
                </label>
                <label className="static-wan-field">
                  {t("Allow exceptions")}
                  <textarea
                    rows={5}
                    value={allow}
                    onChange={(e) => setAllow(e.target.value)}
                  />
                </label>
                <label className="static-wan-field">
                  {t(
                    "Source CIDRs, one per line. Empty means all LAN clients. Addresses can change.",
                  )}
                  <textarea
                    rows={3}
                    value={scopes}
                    onChange={(e) => setScopes(e.target.value)}
                  />
                </label>
              </div>
              <details>
                <summary>{t("Import a trusted list")}</summary>
                <p>
                  {t(
                    "Loading replaces the selected draft. Verify the digest independently.",
                  )}
                </p>
                <label className="static-wan-field">
                  {t("HTTPS source")}
                  <input
                    value={url}
                    autoComplete="off"
                    maxLength={1024}
                    onChange={(e) => setUrl(e.target.value)}
                  />
                </label>
                <label className="static-wan-field">
                  SHA-256
                  <input
                    value={digest}
                    autoComplete="off"
                    maxLength={64}
                    onChange={(e) => setDigest(e.target.value)}
                  />
                </label>
                <label className="static-wan-field">
                  {t("Destination list")}
                  <select
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                  >
                    <option value="block">{t("Block domains")}</option>
                    <option value="allow">{t("Allow exceptions")}</option>
                  </select>
                </label>
                <button
                  type="button"
                  className="refresh-button"
                  disabled={!url || digest.length !== 64}
                  onClick={() => void update("preview")}
                >
                  {t("Load for review")}
                </button>
              </details>
            </>
          )}
        </fieldset>
      )}
      {savedDNSSEC && (
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("Check a DNS name using the saved profile (A record)")}
            <input
              type="text"
              maxLength={253}
              value={probe}
              disabled={disabled}
              onChange={(e) => {
                setProbe(e.target.value);
                setResult("");
              }}
            />
          </label>
          <button
            className="refresh-button"
            type="button"
            disabled={disabled || !probe.trim()}
            onClick={() => void update("probe")}
          >
            {t("Check DNSSEC")}
          </button>
          {result && <output>{t(result)}</output>}
        </div>
      )}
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
            message === "Review the imported list before saving." ||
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
