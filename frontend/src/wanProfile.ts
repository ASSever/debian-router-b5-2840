import type { ApiRequest } from "./api";

export const pppoeDisconnectPath = "/api/network/wan/pppoe/disconnect";

export const wanProtocols = {
  dhcp: "DHCP",
  static: "Static IPv4",
  pppoe: "PPPoE",
  unknown: "External configuration",
  unsupported: "Unsupported WAN configuration",
};

export const wanStates = {
  unknown: "Unavailable",
  waiting: "Waiting for WAN settings",
  link_down: "WAN link is down",
  leased: "DHCP lease acquired",
  released: "WAN temporarily disconnected",
  configured: "Static IPv4 is active",
  connected: "Connected",
};

type IPProfile = {
  addresses: string[];
  gateways: string[];
  dns: string[];
  default_route: boolean;
};

export type WanProfile = {
  dhcp_provider?: {
    client_id?: string;
    hostname?: string;
    route_metric?: number;
    dns_mode?: string;
    dns?: string[];
  };
  ipv4_source?: string;
  dns_source?: string;
  can_switch_ipv4?: boolean;
  revision: number;
  protocol: keyof typeof wanProtocols;
  state: keyof typeof wanStates;
  physical_device: string;
  effective_device?: string;
  physical_carrier: boolean | null;
  ipv4: IPProfile;
  ipv6: IPProfile;
  mtu?: number;
  mac?: string;
  vlan?: { id: number; priority: number };
  dhcp_lease?: { server?: string; remaining_seconds?: number };
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

export function isIPProfile(value: unknown): value is IPProfile {
  return (
    isRecord(value) &&
    typeof value.default_route === "boolean" &&
    [value.addresses, value.gateways, value.dns].every(
      (list) =>
        Array.isArray(list) && list.every((item) => typeof item === "string"),
    )
  );
}

export function isWanProfile(value: unknown): value is WanProfile {
  return (
    isRecord(value) &&
    typeof value.revision === "number" &&
    Number.isSafeInteger(value.revision) &&
    value.revision >= 0 &&
    (value.can_switch_ipv4 === undefined ||
      typeof value.can_switch_ipv4 === "boolean") &&
    typeof value.protocol === "string" &&
    Object.hasOwn(wanProtocols, value.protocol) &&
    typeof value.state === "string" &&
    Object.hasOwn(wanStates, value.state) &&
    typeof value.physical_device === "string" &&
    (value.effective_device === undefined ||
      typeof value.effective_device === "string") &&
    (value.physical_carrier === null ||
      typeof value.physical_carrier === "boolean") &&
    (value.mtu === undefined || typeof value.mtu === "number") &&
    (value.mac === undefined || typeof value.mac === "string") &&
    (value.vlan === undefined ||
      (isRecord(value.vlan) &&
        typeof value.vlan.id === "number" &&
        typeof value.vlan.priority === "number")) &&
    (value.dhcp_lease === undefined ||
      (isRecord(value.dhcp_lease) &&
        (value.dhcp_lease.server === undefined ||
          typeof value.dhcp_lease.server === "string") &&
        (value.dhcp_lease.remaining_seconds === undefined ||
          (typeof value.dhcp_lease.remaining_seconds === "number" &&
            Number.isSafeInteger(value.dhcp_lease.remaining_seconds) &&
            value.dhcp_lease.remaining_seconds >= 0)))) &&
    (value.dhcp_provider === undefined ||
      (isRecord(value.dhcp_provider) &&
        (value.dhcp_provider.hostname === undefined ||
          typeof value.dhcp_provider.hostname === "string") &&
        (value.dhcp_provider.client_id === undefined ||
          typeof value.dhcp_provider.client_id === "string") &&
        (value.dhcp_provider.dns_mode === undefined ||
          typeof value.dhcp_provider.dns_mode === "string") &&
        (value.dhcp_provider.route_metric === undefined ||
          Number.isSafeInteger(value.dhcp_provider.route_metric)) &&
        (value.dhcp_provider.dns === undefined ||
          (Array.isArray(value.dhcp_provider.dns) &&
            value.dhcp_provider.dns.every((s) => typeof s === "string"))))) &&
    isIPProfile(value.ipv4) &&
    isIPProfile(value.ipv6)
  );
}

export async function readWanProfile(
  api: ApiRequest,
  signal: AbortSignal,
): Promise<WanProfile | null> {
  try {
    const response = await api("/api/network/wan/profile", {
      signal,
      timeoutMs: 6_000,
    });
    const value: unknown = response.ok ? await response.json() : null;
    return isWanProfile(value) ? value : null;
  } catch {
    return null;
  }
}
