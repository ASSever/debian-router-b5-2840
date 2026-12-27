import { different, useUnsaved } from "./drafts";
import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";
import type { WanProfile } from "./wanProfile";
import { useEffect, useEffectEvent, useState, type FormEvent } from "react";

const endpoint = "/api/network/wan/line";

type Settings = {
  vlan_id: number;
  priority: number;
  mtu: number;
  mac: string;
};

type Status = {
  revision: number;
  can_apply: boolean;
  config: Settings;
  interface: string;
};

async function request<T>(api: ApiRequest, body?: object): Promise<T> {
  const response = await api(endpoint, {
    method: body ? "POST" : "GET",
    timeoutMs: 22_000,
    ...(body && {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  });
  const data = await response.json();
  if (!response.ok) {
    const messages: Record<string, string> = {
      invalid_vlan_id: "Enter a VLAN ID from 1 to 4094 or leave it blank.",
      invalid_vlan_priority: "Enter a priority from 0 to 7 with a VLAN ID.",
      invalid_wan_mtu: "Enter an MTU from 1280 to 1500 or leave it blank.",
      invalid_wan_mac: "Enter a valid unicast Ethernet MAC address.",
      dhcp_wan_revision_conflict:
        "The WAN profile changed. Review it and try again.",
      invalid_pppoe_line_size:
        "Check PPPoE MTU and MRU against the Ethernet MTU.",
      network_change_conflict:
        "This change conflicts with the active network settings or transaction.",
      wan_line_apply_failed: "Could not apply the WAN line settings.",
    };
    throw new Error(messages[data?.error] ?? "WAN line request failed.");
  }
  return data as T;
}

export default function WANLinePanel({
  profile,
}: {
  profile: WanProfile | null;
}) {
  const { t } = useLocale();
  const api = useApi();
  const { active, blocked, refresh } = useNetworkTransaction();
  const [status, setStatus] = useState<Status | null>(null);
  const [settings, setSettings] = useState<Settings>({
    vlan_id: 0,
    priority: 0,
    mtu: 0,
    mac: "",
  });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const changed = !!status && different(settings, status.config);
  useUnsaved(changed);
  const receive = useEffectEvent((value: Status) => {
    if (!changed) {
      setStatus(value);
      setSettings(value.config);
    }
  });
  useEffect(() => {
    let current = true;
    void request<Status>(api)
      .then((value) => {
        if (!current) return;
        if (!value.config || typeof value.revision !== "number") {
          throw new Error("WAN line status is unavailable.");
        }
        receive(value);
      })
      .catch(() => {
        if (!current) return;
        setStatus((previous) => previous && { ...previous, can_apply: false });
        setMessage("WAN line status is unavailable.");
      });
    return () => {
      current = false;
    };
  }, [api, profile?.revision, active]);

  const locked =
    busy ||
    blocked ||
    !status?.can_apply ||
    status.revision !== profile?.revision ||
    profile.physical_carrier !== true;

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (locked || !status) return;
    setBusy(true);
    setMessage("");
    try {
      await request(api, {
        ...settings,
        mac: settings.mac.trim(),
        revision: status.revision,
      });
      setStatus(null);
    } catch (error) {
      setMessage(knownMessage(error, "WAN line request failed."));
    } finally {
      refresh();
      setBusy(false);
    }
  }

  return (
    <form className="static-wan-form" onSubmit={apply}>
      <h3>{t("WAN line settings")}</h3>
      <p className="static-wan-note">
        {t(
          "Leave VLAN ID, MTU and MAC blank to restore the default Ethernet settings.",
        )}
      </p>
      {status && (
        <p className="static-wan-note" aria-live="polite">
          {status.interface}
        </p>
      )}
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("VLAN ID")}
          <input
            type="number"
            min="1"
            max="4094"
            placeholder={t("Untagged")}
            value={settings.vlan_id || ""}
            onChange={(event) => {
              const vlan_id = Number(event.target.value);
              setSettings((current) => ({
                ...current,
                vlan_id,
                priority: vlan_id ? current.priority : 0,
              }));
            }}
            disabled={locked}
          />
        </label>
        <label className="static-wan-field">
          {t("VLAN egress priority (PCP)")}
          <input
            type="number"
            min="0"
            max="7"
            value={settings.priority}
            onChange={(event) => {
              const priority = Number(event.target.value);
              setSettings((current) => ({ ...current, priority }));
            }}
            disabled={locked || settings.vlan_id === 0}
          />
        </label>
        <label className="static-wan-field">
          MTU
          <input
            type="number"
            min="1280"
            max="1500"
            placeholder={t("Default")}
            value={settings.mtu || ""}
            onChange={(event) => {
              const mtu = Number(event.target.value);
              setSettings((current) => ({ ...current, mtu }));
            }}
            disabled={locked}
          />
        </label>
        <label className="static-wan-field">
          {t("MAC clone")}
          <input
            type="text"
            autoComplete="off"
            maxLength={17}
            placeholder={t("Original address")}
            value={settings.mac}
            onChange={(event) => {
              const mac = event.target.value;
              setSettings((current) => ({ ...current, mac }));
            }}
            disabled={locked}
          />
        </label>
      </div>
      <div className="static-wan-actions">
        <button className="primary-button" type="submit" disabled={locked}>
          {t("Apply line settings temporarily")}
        </button>
      </div>
      {message && (
        <p className="static-wan-feedback" role="alert">
          {t(message)}
        </p>
      )}
    </form>
  );
}
