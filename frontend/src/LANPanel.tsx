import { different, useUnsaved } from "./drafts";
import { useLocale, type Message } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { usePanelRead } from "./usePanelRead";
import PanelReadNotice from "./PanelReadNotice";
import { planSubnet, type AddressField } from "./lanSubnet";
import "./lanProfile.css";
import {
  useFormTransaction,
  useNetworkTransaction,
} from "./networkTransaction";
import FormCountdown from "./FormCountdown";
import { useCallback, useEffect, useState, type FormEvent } from "react";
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
  transition?: { id: string; stage: string };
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
    readonly code: string,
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

function normalizedOptions(dhcp?: DHCP): DHCP | undefined {
  if (!dhcp) return undefined;
  return {
    enabled: dhcp.enabled,
    lease_seconds: dhcp.lease_seconds,
    gateway: dhcp.gateway?.trim() || undefined,
    dns: dhcp.dns?.some((value) => value.trim()) ? dhcp.dns : undefined,
    domain: dhcp.domain?.trim() || undefined,
    ntp: dhcp.ntp?.some((value) => value.trim()) ? dhcp.ntp : undefined,
  };
}

// Compare the sorted bridge members, segments and port tags returned by preview.
function normalizedBridge(bridge: Settings["bridge"]) {
  if (!bridge) return undefined;
  const { vlan } = bridge;
  return {
    ...bridge,
    members: [...bridge.members].sort(),
    vlan: vlan && {
      segments: [...vlan.segments].sort((a, b) => a.vid - b.vid),
      ports: vlan.ports
        .map((port) => ({
          ...port,
          tagged: [...port.tagged].sort((a, b) => a - b),
        }))
        .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
    },
  };
}
function validTransaction(value: Transaction) {
  return (
    !!value &&
    /^[a-f0-9]{32}$/.test(value.transaction_id) &&
    Number.isFinite(Date.parse(value.expires_at))
  );
}
export default function LANPanel() {
  const { t, message: localize } = useLocale();
  const api = useApi();
  const [status, setStatus] = useState<Status>();
  const [draft, setDraft] = useState<{ base: Settings; fields: Draft }>();
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Transaction | null>(null);
  const clock = useFormTransaction("lan", pending?.transaction_id);
  const { blocked } = useNetworkTransaction();
  const [message, setMessage] = useState<Message>("");
  const [suggestion, setSuggestion] = useState<Settings>();
  const [preview, setPreview] = useState<Preview>();
  const [confirmDHCPDisabled, setConfirmDHCPDisabled] = useState(false);
  const [invalid, setInvalid] = useState<{
    field: AddressField;
    message: string;
  }>();
  const [uncertain, setUncertain] = useState(false);
  const [accepted, setAccepted] = useState<Settings>();
  const receive = useCallback((value: Status) => {
    if (
      !value?.config ||
      typeof value.config.address !== "string" ||
      typeof value.config.pool_start !== "string" ||
      typeof value.config.pool_end !== "string" ||
      !Array.isArray(value.addresses) ||
      !value.addresses.every((item) => typeof item === "string") ||
      typeof value.managed !== "boolean" ||
      (value.pending && !validTransaction(value.pending)) ||
      (value.config.bridge && !Array.isArray(value.config.bridge.members))
    )
      throw new Error();
    setStatus(value);
    // A lost apply reply may be followed by the same candidate in the
    // pending profile. An unrelated local draft must survive that read.
    if (value.pending)
      setDraft((current) =>
        current && !different(current.fields, draftFrom(value.config))
          ? undefined
          : current,
      );
    setPending(value.pending ?? null);
    setAccepted(undefined);
    setUncertain(false);
    setMessage((old) =>
      old ===
      "LAN result unknown. Refresh the LAN and transaction before trying again."
        ? ""
        : old,
    );
    setPreview(undefined);
    setConfirmDHCPDisabled(false);
    setSuggestion(undefined);
  }, []);
  const read = usePanelRead(endpoint, receive, {
    revision: clock.revision,
    paused: clock.changing,
    retryRead: true,
    timeoutMs: 10000,
  });
  const fresh = !!status && !read.loading && !read.error && !uncertain;
  const decision =
    fresh && clock.decision?.id === status?.transition?.id
      ? clock.decision?.stage
      : null;
  const saved = status?.config;
  const current = accepted ?? saved;
  const form: Draft =
    (!pending && draft?.fields) ||
    (current
      ? draftFrom(current)
      : { gateway: "", mask: "", pool_start: "", pool_end: "" });
  const dhcp = form.dhcp ?? legacyDHCP;
  const stale = !!draft && !!saved && different(draft.base, saved);
  const locked = busy || !!pending || !fresh || stale;
  const subnet = planSubnet(form, dhcp.gateway);
  const openLAN = lanURL + "/lan";
  const canConfirm =
    clock.canConfirm &&
    fresh &&
    !!status?.ready &&
    !!status.managed &&
    status.pending?.transaction_id === pending?.transaction_id &&
    status.transition?.id === pending?.transaction_id &&
    status.transition?.stage === "pending" &&
    window.location.protocol === "https:" &&
    window.location.port === "8443" &&
    (window.location.hostname === "router.home.arpa" ||
      window.location.hostname === form.gateway);
  const canApply =
    !!preview &&
    !locked &&
    !blocked &&
    !preview.blocked_count &&
    (preview.candidate.dhcp?.enabled !== false || confirmDHCPDisabled);
  useUnsaved(!!draft);
  function reset() {
    setMessage("");
    setInvalid(undefined);
    setPreview(undefined);
    setSuggestion(undefined);
    setConfirmDHCPDisabled(false);
  }
  function setForm(next: Draft) {
    if (!saved || stale) return;
    reset();
    setDraft(
      different(next, draftFrom(saved))
        ? { base: saved, fields: next }
        : undefined,
    );
  }
  function recheckStatus() {
    clock.refresh();
    read.refresh();
  }

  useEffect(() => {
    if (invalid && !busy)
      document.getElementById("lan-" + invalid.field)?.focus();
  }, [invalid, busy]);
  function fieldProps(field: AddressField) {
    const error = invalid?.field === field;
    return {
      id: "lan-" + field,
      "aria-invalid": error || undefined,
      "aria-describedby": error ? "lan-input-error" : undefined,
    };
  }
  async function update(action: "preview" | "apply" | "confirm" | "rollback") {
    if (busy) return;
    if (action === "preview" && locked) return;
    if (action === "apply" && !canApply) return;
    if (action === "confirm" || action === "rollback") {
      if (
        !pending ||
        !clock.allow(action) ||
        (action === "confirm" && !canConfirm)
      )
        return;
    }
    setMessage("");
    setSuggestion(undefined);
    setInvalid(undefined);
    if (action === "preview" && "issue" in subnet) {
      setPreview(undefined);
      setInvalid(subnet.issue);
      return;
    }
    setBusy(true);
    try {
      if (action === "preview") {
        setPreview(undefined);
        setConfirmDHCPDisabled(false);
        const options = form.dhcp && {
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
          dhcp: options,
          bridge: form.bridge,
        });
        if (
          !planned ||
          !/^[a-f0-9]{64}$/.test(planned.revision) ||
          !Number.isInteger(planned.blocked_count) ||
          !Array.isArray(planned.blocked) ||
          planned.blocked_count < planned.blocked.length ||
          !("address" in subnet) ||
          planned.endpoint?.url !== openLAN ||
          planned.endpoint.subnet !== subnet.subnet ||
          planned.endpoint.gateway !== form.gateway.trim() ||
          planned.candidate?.address !== subnet.address ||
          planned.candidate.pool_start !== form.pool_start.trim() ||
          planned.candidate.pool_end !== form.pool_end.trim() ||
          different(planned.candidate.dhcp, normalizedOptions(options)) ||
          different(planned.candidate.bridge, normalizedBridge(form.bridge))
        )
          throw new Error();
        setForm(draftFrom(planned.candidate));
        setPreview(planned);
      } else if (action === "apply" && preview) {
        const result = await request<Transaction>(api, "", {
          ...preview.candidate,
          revision: preview.revision,
          ...(preview.candidate.dhcp?.enabled === false && {
            confirm_dhcp_disabled: confirmDHCPDisabled,
          }),
        });
        if (!validTransaction(result)) throw new Error();
        setAccepted(preview.candidate);
        setPreview(undefined);
        setDraft(undefined);
        setPending(result);
      } else if (pending) {
        await request(api, "/" + action, {
          transaction_id: pending.transaction_id,
        });
        recheckStatus();
      }
    } catch (error) {
      setPreview(undefined);
      const conflict = error instanceof LANError ? error.conflict : undefined;
      setSuggestion(conflict?.suggestion);
      if (error instanceof LANError && error.code === "invalid_lan_pool") {
        setInvalid({ field: "pool_start", message: error.message });
      } else if (
        action !== "preview" &&
        (!(error instanceof LANError) || error.code === "lan_apply_failed")
      ) {
        setUncertain(true);
        setMessage(
          "LAN result unknown. Refresh the LAN and transaction before trying again.",
        );
      } else {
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
      }
      if (action !== "preview") recheckStatus();
    } finally {
      setBusy(false);
    }
  }

  function plan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void update("preview");
  }
  function changeDHCP(patch: Partial<DHCP>) {
    const dhcpNext = { ...dhcp, ...patch };
    setForm({
      ...form,
      dhcp:
        !saved?.dhcp && !different(normalizedOptions(dhcpNext), legacyDHCP)
          ? undefined
          : dhcpNext,
    });
  }

  return (
    <form
      className="static-wan-form lan-profile"
      id="lan-review"
      tabIndex={-1}
      onSubmit={plan}
    >
      <div className="wan-heading">
        <h3>{t("Network / LAN")}</h3>
        <PanelReadNotice
          read={read}
          loading="Loading…"
          failure="LAN status is unavailable."
          refresh="Refresh LAN status"
          stale={!!status}
          busy={busy}
        />
      </div>
      {busy && <p role="status">{t("Waiting for the LAN response…")}</p>}
      {stale && !pending && (
        <p role="alert">
          {t(
            "The LAN changed. Review the current profile and discard the old draft.",
          )}
        </p>
      )}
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
      {decision === "rolled-back" && !pending && (
        <p role="status">
          {t("The router restored the previous LAN settings.")}
        </p>
      )}
      {decision === "confirmed" && !pending && !message && (
        <p role="status">{t("The router confirmed the LAN profile.")}</p>
      )}
      {decision === "failed" && !pending && (
        <p role="alert">
          {t(
            "The router could not complete LAN recovery. Check through the management connection.",
          )}
        </p>
      )}
      {status?.endpoint && !pending && (
        <dl className="lan-facts">
          <div>
            <dt>{t("Gateway")}</dt>
            <dd>{status.endpoint.gateway}</dd>
          </div>
          <div>
            <dt>{t("Subnet")}</dt>
            <dd>{status.endpoint.subnet}</dd>
          </div>
          <div>
            <dt>{t("DHCP pool")}</dt>
            <dd>
              {status.config.pool_start} – {status.config.pool_end}
            </dd>
          </div>
          <div>
            <dt>{t("Management URL")}</dt>
            <dd>
              <a href={openLAN}>{openLAN}</a>
            </dd>
          </div>
        </dl>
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
      <fieldset className="lan-addresses" disabled={locked}>
        <legend>{t("Subnet and DHCP pool")}</legend>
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
                {...fieldProps(field)}
                inputMode={field === "mask" ? "text" : "decimal"}
                value={form[field]}
                disabled={locked}
                onChange={(event) => {
                  setForm({ ...form, [field]: event.target.value });
                }}
              />
            </label>
          ))}
        </div>
        {!pending && (
          <p>
            {t(
              "Enter a prefix length such as 24 or a subnet mask such as 255.255.255.0.",
            )}
          </p>
        )}

        {"subnet" in subnet && !pending && (
          <p className="lan-projection">
            {t("Local calculation")} · {subnet.subnet} ·{" "}
            {t("Pool size: {count}", { count: subnet.size })}
          </p>
        )}
        {invalid && (
          <p id="lan-input-error" role="alert">
            {t(invalid.message)}
          </p>
        )}
      </fieldset>
      <fieldset disabled={locked}>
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
              {...fieldProps("advertised")}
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
      <fieldset disabled={locked || !status?.managed}>
        <legend>{t("LAN bridge")}</legend>
        <label>
          <input
            type="checkbox"
            checked={!!form.bridge}
            disabled={!!form.bridge?.vlan}
            onChange={(event) => {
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
                      setForm({ ...form, bridge: { ...form.bridge, vlan } });
                    }}
                  />
                )}
              </>
            )}
          </>
        )}
      </fieldset>
      {preview && (
        <section className="lan-preview" aria-label={t("LAN change preview")}>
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
            <ul role="alert">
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
      {preview && blocked && (
        <p role="alert">
          {t("Check the network operation before applying LAN settings.")}
        </p>
      )}
      {pending ? (
        <div className="pending-banner" tabIndex={-1}>
          {clock.canConfirm && (
            <>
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
            </>
          )}
          {clock.canConfirm && !canConfirm && (
            <p>
              {t(
                "Confirm from the new IPv4 LAN address over trusted HTTPS on port 8443. The management tunnel can restore the old settings.",
              )}
            </p>
          )}
          <FormCountdown
            seconds={clock.seconds}
            canRollback={clock.canRollback}
            retry={recheckStatus}
          />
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
              disabled={busy || !canConfirm}
              onClick={() => void update("confirm")}
            >
              {t("Confirm LAN settings")}
            </button>
            <button
              className="danger-button"
              type="button"
              disabled={busy || !clock.canRollback}
              onClick={() => void update("rollback")}
            >
              {t("Restore previous LAN")}
            </button>
          </>
        ) : (
          <>
            <button type="submit" className="refresh-button" disabled={locked}>
              {t("Preview LAN change")}
            </button>
            {preview && (
              <button
                type="button"
                className="primary-button"
                disabled={!canApply}
                onClick={() => void update("apply")}
              >
                {t("Apply LAN temporarily")}
              </button>
            )}
          </>
        )}
        {suggestion && !pending && (
          <button
            disabled={locked}
            className="refresh-button"
            type="button"
            onClick={() => {
              setForm({
                ...draftFrom(suggestion),
                dhcp: form.dhcp,
                bridge: form.bridge,
              });
            }}
          >
            {t("Use") + " "}
            {suggestion.address}
          </button>
        )}
        {draft && !pending && (
          <button
            className="refresh-button"
            type="button"
            disabled={busy}
            onClick={() => {
              reset();
              setDraft(undefined);
            }}
          >
            {t("Discard LAN draft")}
          </button>
        )}
      </div>
      {message && (
        <p className="static-wan-feedback" role="alert">
          {localize(message)}
        </p>
      )}
    </form>
  );
}
