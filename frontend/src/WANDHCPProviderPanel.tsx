import { useUnsaved, different } from "./drafts";
import { useState, type FormEvent } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";
import type { WanProfile } from "./wanProfile";

export default function WANDHCPProviderPanel({
  profile,
}: {
  profile: WanProfile;
}) {
  const { t } = useLocale();
  const api = useApi();
  const transaction = useNetworkTransaction();
  const config = profile.dhcp_provider;
  const [clientID, setClientID] = useState(config?.client_id ?? "");
  const [hostname, setHostname] = useState(config?.hostname ?? "");
  const [metric, setMetric] = useState(config?.route_metric?.toString() ?? "");
  const [mode, setMode] = useState(config?.dns_mode ?? "");
  const [dns, setDNS] = useState(config?.dns?.join(", ") ?? "");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  useUnsaved(
    different(
      [
        clientID,
        hostname,
        Number(metric),
        mode,
        dns.split(/[,\s]+/).filter(Boolean),
      ],
      [
        config?.client_id ?? "",
        config?.hostname ?? "",
        config?.route_metric ?? 0,
        config?.dns_mode ?? "",
        config?.dns ?? [],
      ],
    ),
  );
  const locked =
    transaction.blocked || busy || profile.physical_carrier !== true;

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (locked) return;
    setBusy(true);
    setMessage("");
    try {
      await requireOK(
        await api("/api/network/wan/dhcp/provider", {
          ...jsonBody({
            revision: profile.revision,
            client_id: clientID,
            hostname: hostname.trim(),
            route_metric: Number(metric),
            dns_mode: mode,
            dns: mode === "manual" ? dns.split(/[,\s]+/).filter(Boolean) : [],
          }),
          method: "POST",
          timeoutMs: 22_000,
        }),
      );
    } catch (error) {
      const code = error instanceof ApiError ? error.code : "";
      setMessage(
        code === "dhcp_wan_revision_conflict"
          ? "The WAN profile changed. Review it and try again."
          : code === "wan_dhcp_metric_conflicts_with_management"
            ? "Choose a route metric that preserves management priority."
            : "Could not apply DHCP provider settings.",
      );
    } finally {
      setBusy(false);
      transaction.refresh();
    }
  }

  return (
    <form className="static-wan-form" onSubmit={(event) => void apply(event)}>
      <h3>{t("DHCP provider settings")}</h3>
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("DHCP client identifier")}
          <select
            value={clientID}
            disabled={locked}
            onChange={(event) => setClientID(event.target.value)}
          >
            <option value="">{t("Default")}</option>
            <option value="mac">MAC</option>
            <option value="duid">DUID + IAID</option>
            <option value="duid-only">DUID</option>
          </select>
        </label>
        <label className="static-wan-field">
          {t("DHCP hostname")}
          <input
            value={hostname}
            disabled={locked}
            maxLength={63}
            onChange={(event) => setHostname(event.target.value)}
          />
        </label>
        <label className="static-wan-field">
          {t("WAN route metric")}
          <input
            type="number"
            step={1}
            min={1}
            max={4294967295}
            value={metric}
            placeholder="5000"
            disabled={locked}
            onChange={(event) => setMetric(event.target.value)}
          />
        </label>
        <label className="static-wan-field">
          {t("WAN upstream DNS policy")}
          <select
            value={mode}
            disabled={locked}
            onChange={(event) => setMode(event.target.value)}
          >
            <option value="">{t("System resolver settings")}</option>
            <option value="auto">{t("DNS from the DHCP server")}</option>
            <option value="manual">{t("Manual WAN DNS")}</option>
          </select>
        </label>
        {mode === "manual" && (
          <label className="static-wan-field">
            {t("WAN upstream IPv4 DNS servers")}
            <input
              value={dns}
              disabled={locked}
              maxLength={52}
              required
              onChange={(event) => setDNS(event.target.value)}
            />
          </label>
        )}
      </div>
      <button className="primary-button" type="submit" disabled={locked}>
        {t("Apply DHCP provider settings temporarily")}
      </button>
      {message && <p role="alert">{t(message)}</p>}
    </form>
  );
}
