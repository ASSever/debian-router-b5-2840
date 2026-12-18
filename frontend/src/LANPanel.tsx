import { useLocale, type Message } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useEffect, useState, type FormEvent } from "react";
import LANVLANFields from "./LANVLANFields";
import { newVLANPlan, type VLANPlan } from "./lanVLANPlan";

const endpoint = "/api/network/lan";
const lanURL = "https://router.home.arpa:8443";

type DHCP = {
  enabled: boolean;
  lease_seconds: number;
  gateway?: string;
  dns?: string[];
  domain?: string;
  ntp?: string[];
};
type Settings = {
  address: string;
  pool_start: string;
  pool_end: string;
  dhcp?: DHCP;
  bridge?: { members: string[]; stp: boolean; vlan?: VLANPlan };
};
const legacyDHCP: DHCP = { enabled: true, lease_seconds: 43200 };
type Draft = Omit<Settings, "address"> & { gateway: string; mask: string };

function draftFrom(config: Settings): Draft {
  const [gateway, mask] = config.address.split("/");
  return {
    gateway,
    mask,
    pool_start: config.pool_start,
    pool_end: config.pool_end,
    dhcp: config.dhcp,
    bridge: config.bridge,
  };
}
type Transaction = { transaction_id: string; expires_at: string };
type Endpoint = {
  gateway: string;
  subnet: string;
  prefix: number;
  url: string;
};
type Preview = {
  revision: string;
  interface: string;
  current: Settings | null;
  candidate: Settings;
  endpoint: Endpoint;
  reservations: number;
  port_forwards: number;
  blocked_count: number;
  blocked: { code: string; address?: string }[];
};
type Status = {
  config: Settings;
  addresses: string[];
  managed: boolean;
  wan_online: boolean;
  pending?: Transaction;
  interface: string;
  endpoint?: Endpoint;
  ready: boolean;
  vlan_ready?: boolean;
  transition?: { stage: string };
  bridges?: {
    name: string;
    members: string[];
    stp: boolean;
    managed: boolean;
  }[];
};
type Conflict = { interfaces: string[]; prefix: string; suggestion?: Settings };

class LANError extends Error {
  constructor(
    code: string,
    readonly conflict?: Conflict,
  ) {
    const messages: Record<string, string> = {
      invalid_lan_address: "Enter a usable IPv4 address and prefix.",
      invalid_lan_bridge:
        "Enter unique Ethernet ports including the assigned LAN port.",
      lan_bridge_conflict:
        "Check bridge ownership, existing port configuration and routed IPv6 before retrying.",
      invalid_lan_vlan: "Check VLAN IDs, port membership and IPv4 pools.",
      lan_vlan_conflict:
        "Confirm the bridge and firewall zones before applying VLANs.",
      lan_segment_overlap: "A VLAN overlaps an existing subnet or route.",
      invalid_lan_pool:
        "Enter an ordered pool within the LAN subnet, excluding the router, network and broadcast addresses.",
      invalid_lan_dhcp:
        "Check the DHCP lease time, gateway, DNS addresses, domain and NTP addresses.",
      confirm_lan_dhcp_disabled:
        "Acknowledge the loss of DHCP before applying this LAN profile.",
      network_change_pending:
        "Finish the current network change before applying LAN settings.",
      lan_reservation_conflict:
        "Edit or remove DHCP reservations that fall outside the new LAN or use its gateway address.",
      lan_dns_address_conflict:
        "The new LAN gateway matches a configured DNS upstream. Change the DNS upstream first.",
      lan_firewall_target_conflict:
        "Remove port forwards whose destinations would fall outside the new LAN or use its gateway address.",
      lan_routing_conflict:
        "Remove static routes whose destination overlaps the new LAN subnet.",
      lan_preview_required: "Preview the LAN change before applying it.",
      lan_preview_conflict:
        "The LAN or its dependencies changed. Preview the change again.",
      lan_confirmation_requires_new_address:
        "Reconnect the LAN client and open the new address before confirming.",
      lan_confirmation_failed:
        "The router could not verify the new LAN. Automatic rollback remains armed until the deadline.",
    };
    super(messages[code] ?? "The LAN request could not be completed.");
  }
}

async function request<T>(
  api: ApiRequest,
  suffix = "",
  body?: object,
): Promise<T> {
  const response = await api(endpoint + suffix, {
    timeoutMs: 22_000,
    ...(body && {
      method: "POST",
      body: JSON.stringify(body),
      headers: { "Content-Type": "application/json" },
    }),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new LANError(
      data.error,
      data.error === "lan_overlap" ? data : undefined,
    );
  }
  return data;
}

export default function LANPanel() {
  const { t, measure, message: localize } = useLocale();
  const api = useApi();
  const [status, setStatus] = useState<Status | null>(null);
  const [form, setForm] = useState<Draft>({
    gateway: "",
    mask: "",
    pool_start: "",
    pool_end: "",
  });
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Transaction | null>(null);
  const [seconds, setSeconds] = useState(0);
  const [message, setMessage] = useState<Message>("");
  const [suggestion, setSuggestion] = useState<Settings>();
  const [preview, setPreview] = useState<Preview>();
  const [confirmDHCPDisabled, setConfirmDHCPDisabled] = useState(false);
  const [recheck, setRecheck] = useState(0);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(
      () => {
        void request<Status>(api)
          .then((value) => {
            if (!active) return;
            setStatus(value);
            setForm(draftFrom(value.config));
            setPending(value.pending ?? null);
            if (value.pending) {
              setPending(value.pending);
              setSeconds(
                Math.max(
                  0,
                  Math.ceil(
                    (Date.parse(value.pending.expires_at) - Date.now()) / 1000,
                  ),
                ),
              );
            }
          })
          .catch(() => {
            if (active) setMessage("LAN status is unavailable.");
          });
      },
      recheck > 0 ? 1500 : 0,
    );
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [api, recheck]);

  useEffect(() => {
    if (!pending) return;
    const interval = window.setInterval(() => {
      const remaining = Math.max(
        0,
        Math.ceil((Date.parse(pending.expires_at) - Date.now()) / 1000),
      );
      setSeconds(remaining);
      if (remaining === 0) {
        setPending(null);
        setStatus(null);
        setRecheck((old) => old + 1);
        setMessage(
          "Confirmation time expired. Reconnect to the previous LAN to check the restored settings.",
        );
      }
    }, 1000);
    return () => window.clearInterval(interval);
  }, [pending]);

  async function update(action: "preview" | "apply" | "confirm" | "rollback") {
    setBusy(true);
    setMessage("");
    setSuggestion(undefined);
    try {
      if (action === "preview") {
        setPreview(undefined);
        setConfirmDHCPDisabled(false);
        const dhcp = form.dhcp && {
          ...form.dhcp,
          gateway: form.dhcp.gateway?.trim(),
          dns: form.dhcp.dns?.map((address) => address.trim()).filter(Boolean),
          domain: form.dhcp.domain?.trim(),
          ntp: form.dhcp.ntp?.map((address) => address.trim()).filter(Boolean),
        };
        const planned = await request<Preview>(api, "/preview", {
          address: `${form.gateway.trim()}/${form.mask.trim()}`,
          pool_start: form.pool_start.trim(),
          pool_end: form.pool_end.trim(),
          dhcp,
          bridge: form.bridge,
        });
        setPreview(planned);
        setForm(draftFrom(planned.candidate));
      } else if (
        action === "apply" &&
        preview &&
        !preview.blocked_count &&
        (preview.candidate.dhcp?.enabled !== false || confirmDHCPDisabled)
      ) {
        const result = await request<Transaction>(api, "", {
          ...preview.candidate,
          revision: preview.revision,
          ...(preview.candidate.dhcp?.enabled === false && {
            confirm_dhcp_disabled: confirmDHCPDisabled,
          }),
        });
        setPreview(undefined);
        setSeconds(
          Math.max(
            0,
            Math.ceil((Date.parse(result.expires_at) - Date.now()) / 1000),
          ),
        );
        setPending(result);
      } else if (pending) {
        await request(api, "/" + action, {
          transaction_id: pending.transaction_id,
        });
        setPending(null);
        setStatus(null);
        setRecheck((old) => old + 1);
        setMessage(
          action === "confirm"
            ? "LAN settings saved."
            : "Previous LAN settings restored.",
        );
      }
    } catch (error) {
      if (action === "apply") setPreview(undefined);
      const conflict = error instanceof LANError ? error.conflict : undefined;
      setSuggestion(conflict?.suggestion);
      setMessage(
        conflict
          ? {
              text: "The LAN overlaps {prefix} on {interfaces}.",
              values: {
                prefix: conflict.prefix,
                interfaces: conflict.interfaces.join(", "),
              },
            }
          : error instanceof LANError
            ? error.message
            : "The LAN request could not be completed.",
      );
      if (action === "apply" && !(error instanceof LANError))
        setRecheck((old) => old + 1);
    } finally {
      setBusy(false);
    }
  }

  function plan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void update("preview");
  }
  const openLAN = status?.endpoint?.url ?? lanURL + "/lan";
  const dhcp = form.dhcp ?? legacyDHCP;
  function changeDHCP(patch: Partial<DHCP>) {
    setPreview(undefined);
    setConfirmDHCPDisabled(false);
    setForm({ ...form, dhcp: { ...dhcp, ...patch } });
  }

  return (
    <form className="static-wan-form" onSubmit={plan}>
      <h3>{t("Network / LAN")}</h3>
      {status?.interface && (
        <p>
          {t("Logical LAN")} · {status.interface} ·{" "}
          {t(
            status.managed
              ? status.ready
                ? "LAN ready"
                : "LAN not ready"
              : "LAN profile unmanaged",
          )}
        </p>
      )}
      {!!status?.bridges?.length && (
        <ul aria-label={t("Linux bridges")}>
          {status.bridges.map((bridge) => (
            <li key={bridge.name}>
              {bridge.name} ·{" "}
              {t(bridge.managed ? "Managed bridge" : "External bridge")} ·{" "}
              {bridge.members.join(", ") || "—"} ·{" "}
              {bridge.stp ? t("STP enabled") : t("STP disabled")}
            </li>
          ))}
        </ul>
      )}
      {status?.transition?.stage === "rolled-back" && !pending && (
        <p role="status">
          {t("The router restored the previous LAN settings.")}
        </p>
      )}
      {status?.transition?.stage === "confirmed" && !pending && !message && (
        <p role="status">{t("The router confirmed the LAN profile.")}</p>
      )}
      {status?.transition?.stage === "failed" && !pending && (
        <p role="alert">
          {t(
            "The router could not complete LAN recovery. Check through the management connection.",
          )}
        </p>
      )}
      {status?.endpoint && !pending && (
        <p>
          {t("Gateway")} {status.endpoint.gateway} · {t("Subnet")}{" "}
          {status.endpoint.subnet} · <a href={openLAN}>{openLAN}</a>
        </p>
      )}
      {status && !pending && (
        <p className="static-wan-note">
          {t("Active addresses:")} {status.addresses.join(", ") || "—"}.
          {!status.wan_online &&
            " " +
              t(
                "WAN has no current IPv4 address. Check overlap again after it connects.",
              )}
        </p>
      )}
      <div className="static-wan-fields">
        {(
          [
            ["gateway", "LAN IPv4 gateway"],
            ["mask", "LAN prefix or subnet mask"],
            ["pool_start", "DHCP pool start"],
            ["pool_end", "DHCP pool end"],
          ] as const
        ).map(([field, label]) => (
          <label className="static-wan-field" key={field}>
            {t(label)}
            <input
              required
              autoComplete="off"
              value={form[field]}
              disabled={busy || !!pending || !status}
              onChange={(event) => {
                setPreview(undefined);
                setSuggestion(undefined);
                setForm({ ...form, [field]: event.target.value });
              }}
            />
          </label>
        ))}
      </div>
      <fieldset disabled={busy || !!pending || !status?.managed}>
        <legend>{t("LAN bridge")}</legend>
        <label>
          <input
            type="checkbox"
            checked={!!form.bridge}
            disabled={!!form.bridge?.vlan}
            onChange={(event) => {
              setPreview(undefined);
              setForm({
                ...form,
                bridge: event.target.checked
                  ? {
                      members: status?.config.bridge?.members ?? [
                        status?.interface ?? "",
                      ],
                      stp: true,
                    }
                  : undefined,
              });
            }}
          />
          {t("Use a managed LAN bridge")}
        </label>
        {form.bridge && (
          <>
            <label className="static-wan-field">
              {t("Bridge Ethernet ports, separated by commas")}
              <input
                autoComplete="off"
                required
                disabled={!!form.bridge.vlan}
                value={form.bridge.members.join(",")}
                onChange={(event) => {
                  setPreview(undefined);
                  setForm({
                    ...form,
                    bridge: {
                      members: event.target.value
                        .split(",")
                        .map((name) => name.trim()),
                      stp: form.bridge?.stp ?? true,
                    },
                  });
                }}
              />
            </label>
            <label>
              <input
                type="checkbox"
                checked={form.bridge.stp}
                onChange={(event) => {
                  setPreview(undefined);
                  setForm({
                    ...form,
                    bridge: {
                      ...form.bridge,
                      members: form.bridge?.members ?? [],
                      stp: event.target.checked,
                    },
                  });
                }}
              />
              {t("Enable STP")}
            </label>
            {status?.config.bridge && (
              <>
                <label>
                  <input
                    type="checkbox"
                    checked={!!form.bridge.vlan}
                    onChange={(event) => {
                      if (!form.bridge) return;
                      setPreview(undefined);
                      setForm({
                        ...form,
                        bridge: {
                          ...form.bridge,
                          vlan: event.target.checked
                            ? newVLANPlan(form.bridge.members)
                            : undefined,
                        },
                      });
                    }}
                  />
                  {t("Configure isolated VLANs")}
                </label>
                {status.config.bridge.vlan && (
                  <p>
                    {t(status.vlan_ready ? "VLANs ready" : "VLANs not ready")}
                  </p>
                )}
                {form.bridge.vlan && (
                  <LANVLANFields
                    plan={form.bridge.vlan}
                    change={(vlan) => {
                      if (!form.bridge) return;
                      setPreview(undefined);
                      setForm({ ...form, bridge: { ...form.bridge, vlan } });
                    }}
                  />
                )}
              </>
            )}
          </>
        )}
      </fieldset>
      <fieldset disabled={busy || !!pending || !status}>
        <legend>{t("LAN DHCP server")}</legend>
        <label>
          <input
            type="checkbox"
            checked={dhcp.enabled}
            onChange={(event) => changeDHCP({ enabled: event.target.checked })}
          />
          {t("Offer DHCP leases")}
        </label>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("DHCP lease time in seconds")}
            <input
              type="number"
              min={120}
              max={604800}
              step={1}
              required
              value={dhcp.lease_seconds}
              onChange={(event) =>
                changeDHCP({ lease_seconds: Number(event.target.value) })
              }
            />
          </label>
          <label className="static-wan-field">
            {t("DHCP advertised gateway")}
            <input
              value={dhcp.gateway ?? ""}
              placeholder={form.gateway}
              onChange={(event) => changeDHCP({ gateway: event.target.value })}
            />
          </label>
          <label className="static-wan-field">
            {t("DHCP advertised DNS (comma separated)")}
            <input
              value={dhcp.dns?.join(",") ?? ""}
              placeholder={form.gateway}
              onChange={(event) =>
                changeDHCP({ dns: event.target.value.split(",") })
              }
            />
          </label>
          <label className="static-wan-field">
            {t("DHCP domain name")}
            <input
              value={dhcp.domain ?? ""}
              onChange={(event) => changeDHCP({ domain: event.target.value })}
            />
          </label>
          <label className="static-wan-field">
            {t("DHCP NTP servers (comma separated)")}
            <input
              value={dhcp.ntp?.join(",") ?? ""}
              onChange={(event) =>
                changeDHCP({ ntp: event.target.value.split(",") })
              }
            />
          </label>
        </div>
      </fieldset>
      {!pending && (
        <p>
          {t(
            "Enter a prefix length such as 24 or a subnet mask such as 255.255.255.0.",
          )}
        </p>
      )}
      {preview && (
        <section aria-label={t("LAN change preview")}>
          <h4>{t("LAN change preview")}</h4>
          <p>
            {t("Gateway")} · {preview.current?.address ?? t("Unmanaged")} →{" "}
            {preview.candidate.address} · {t("Subnet")}{" "}
            {preview.endpoint.subnet}
          </p>
          <p>
            {t("DHCP pool")} ·{" "}
            {preview.current
              ? preview.current.pool_start + "–" + preview.current.pool_end
              : t("Unmanaged")}{" "}
            → {preview.candidate.pool_start}–{preview.candidate.pool_end}
          </p>
          {preview.candidate.dhcp?.enabled !== false && (
            <p>
              {t("DHCP lease time in seconds")} ·{" "}
              {preview.candidate.dhcp?.lease_seconds ??
                legacyDHCP.lease_seconds}{" "}
              · {t("Gateway")}{" "}
              {preview.candidate.dhcp?.gateway || preview.endpoint.gateway} ·
              DNS{" "}
              {preview.candidate.dhcp?.dns?.join(", ") ||
                preview.endpoint.gateway}
              {preview.candidate.dhcp?.domain &&
                " · " + preview.candidate.dhcp.domain}
              {preview.candidate.dhcp?.ntp?.length
                ? " · NTP " + preview.candidate.dhcp.ntp.join(", ")
                : null}
            </p>
          )}
          <p>
            {t("DHCP reservations: {count}", { count: preview.reservations })} ·{" "}
            {t("Port forwards: {count}", { count: preview.port_forwards })}
          </p>
          <p>
            {t("Management URL")} · {preview.endpoint.url} ·{" "}
            {preview.endpoint.gateway}
          </p>
          {preview.candidate.dhcp?.enabled === false && (
            <label>
              <input
                type="checkbox"
                disabled={busy}
                checked={confirmDHCPDisabled}
                onChange={(event) =>
                  setConfirmDHCPDisabled(event.target.checked)
                }
              />
              {t(
                "Stop DHCP offers on this LAN. A static IP or another DHCP server is needed to reconnect. Router DNS stays available.",
              )}
            </label>
          )}
          {preview.blocked_count > 0 ? (
            <ul>
              {preview.blocked.map(({ code, address }, index) => (
                <li key={code + index}>
                  {address && address + " · "}
                  {t(new LANError(code).message)}
                </li>
              ))}
              {preview.blocked_count > preview.blocked.length && (
                <li>
                  {t("Additional blocked dependencies: {count}", {
                    count: preview.blocked_count - preview.blocked.length,
                  })}
                </li>
              )}
            </ul>
          ) : (
            <p>{t("Existing reservations and port forwards remain valid.")}</p>
          )}
        </section>
      )}
      {pending ? (
        <div className="pending-banner">
          <p role="status">
            {t(
              dhcp.enabled
                ? "Renew the LAN client's DHCP lease, then open"
                : "Reconnect the LAN client using a static address or another DHCP server, then open",
            )}{" "}
            <a href={openLAN}>{openLAN}</a>
            {" " + t("at") + " "}
            {form.gateway}/{form.mask}.
          </p>
          <p>
            {t(
              "Sign in again after reconnecting. If the page stays unreachable, wait for rollback and reconnect to the previous LAN, or use the management tunnel to restore it.",
            )}
          </p>
          <p role="timer">
            {t(
              "Confirm from the new LAN before automatic rollback in {seconds}.",
              { seconds: measure(seconds, "s") },
            )}
          </p>
        </div>
      ) : (
        <p className="static-wan-note">
          {t("After applying the LAN profile, open")}{" "}
          <a href={lanURL}>{lanURL}</a>
          {" " + t("from the LAN to confirm within five minutes.")}
        </p>
      )}
      <div className="static-wan-actions">
        {pending ? (
          <>
            <button
              className="primary-button"
              type="button"
              disabled={busy || window.location.port !== "8443"}
              onClick={() => void update("confirm")}
            >
              {t("Confirm LAN settings")}
            </button>
            <button
              className="danger-button"
              type="button"
              disabled={busy}
              onClick={() => void update("rollback")}
            >
              {t("Restore previous LAN")}
            </button>
          </>
        ) : (
          <>
            <button
              type="submit"
              className="refresh-button"
              disabled={busy || !status}
            >
              {t("Preview LAN change")}
            </button>
            {preview && (
              <button
                type="button"
                className="primary-button"
                disabled={
                  busy ||
                  !!preview.blocked_count ||
                  (preview.candidate.dhcp?.enabled === false &&
                    !confirmDHCPDisabled)
                }
                onClick={() => void update("apply")}
              >
                {t("Apply LAN temporarily")}
              </button>
            )}
          </>
        )}
        {suggestion && (
          <button
            className="refresh-button"
            type="button"
            onClick={() => {
              setForm({ ...draftFrom(suggestion), dhcp: form.dhcp });
              setSuggestion(undefined);
              setMessage("");
            }}
          >
            {t("Use") + " "}
            {suggestion.address}
          </button>
        )}
        {!status && !pending && !busy && (
          <button
            className="refresh-button"
            type="button"
            onClick={() => setRecheck((old) => old + 1)}
          >
            {t("Refresh LAN status")}
          </button>
        )}
      </div>
      {message && (
        <p
          className="static-wan-feedback"
          role={
            message === "LAN settings saved." ||
            message === "Previous LAN settings restored."
              ? "status"
              : "alert"
          }
        >
          {localize(message)}
        </p>
      )}
    </form>
  );
}
