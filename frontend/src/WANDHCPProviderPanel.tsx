import { useUnsaved, different } from "./drafts";
import { useState, type FormEvent } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";
import type { WanProfile } from "./wanProfile";

type Fields = {
  clientID: string;
  hostname: string;
  metric: string;
  mode: string;
  dns: string;
};
function providerFields(config: WanProfile["dhcp_provider"]): Fields {
  return {
    clientID: config?.client_id ?? "",
    hostname: config?.hostname ?? "",
    metric: config?.route_metric?.toString() ?? "",
    mode: config?.dns_mode ?? "",
    dns: config?.dns?.join(", ") ?? "",
  };
}

export default function WANDHCPProviderPanel({
  profile,
}: {
  profile: WanProfile | null;
}) {
  const { t } = useLocale();
  const api = useApi();
  const transaction = useNetworkTransaction();
  const config =
    profile?.protocol === "dhcp" ? profile.dhcp_provider : undefined;
  const [edit, setEdit] = useState<{ fields: Fields; revision: number } | null>(
    null,
  );
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const saved = providerFields(config);
  const fields = edit?.fields ?? saved;
  const { clientID, hostname, metric, mode, dns } = fields;
  const stale = !!edit && (!config || profile?.revision !== edit.revision);
  useUnsaved(!!edit && (stale || different(fields, saved)));
  if (!config && !edit) return null;
  const locked =
    transaction.blocked ||
    busy ||
    stale ||
    !config ||
    profile?.physical_carrier !== true;
  function change(field: keyof Fields, value: string) {
    if (locked || !profile) return;
    const updated = { ...fields, [field]: value };
    setMessage("");
    setEdit(
      different(updated, saved)
        ? { fields: updated, revision: profile.revision }
        : null,
    );
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (locked || !profile) return;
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
      setEdit(null);
    } catch (error) {
      const code = error instanceof ApiError ? error.code : "";
      setMessage(
        error instanceof ApiError && error.status === undefined
          ? "The result is unknown. Check the network operation and the WAN profile before retrying."
          : code === "dhcp_wan_revision_conflict"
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
    <form
      className="static-wan-form wan-provider"
      aria-labelledby="wan-provider-title"
      onSubmit={(event) => void apply(event)}
    >
      <h3 id="wan-provider-title">{t("DHCP provider settings")}</h3>
      <p className="static-wan-note">
        {t(
          "Confirm only after checking the lease, route metric and DNS policy. The timer restores the previous provider settings.",
        )}
      </p>
      {stale && (
        <p role="alert">
          {t(
            profile
              ? "The WAN profile changed. Review it and try again."
              : "WAN profile unavailable",
          )}
        </p>
      )}
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("DHCP client identifier")}
          <select
            value={clientID}
            disabled={locked}
            onChange={(event) => change("clientID", event.target.value)}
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
            onChange={(event) => change("hostname", event.target.value)}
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
            onChange={(event) => change("metric", event.target.value)}
          />
        </label>
        <label className="static-wan-field">
          {t("WAN upstream DNS policy")}
          <select
            value={mode}
            disabled={locked}
            onChange={(event) => change("mode", event.target.value)}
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
              onChange={(event) => change("dns", event.target.value)}
            />
          </label>
        )}
      </div>
      <div className="static-wan-actions">
        <button className="primary-button" type="submit" disabled={locked}>
          {t("Apply DHCP provider settings temporarily")}
        </button>
        {edit && (
          <button
            type="button"
            className="secondary-button"
            disabled={busy}
            onClick={() => {
              setEdit(null);
              setMessage("");
            }}
          >
            {t("Discard provider edits")}
          </button>
        )}
      </div>
      {message && <p role="alert">{t(message)}</p>}
    </form>
  );
}
