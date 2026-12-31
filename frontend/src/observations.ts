export const observations = {
  up: "Link detected",
  down: "No link",
  ok: "Confirmed",
  stale: "Stale measurement",
  disabled: "Check disabled",
  unavailable: "Unavailable",
  waiting: "Awaiting observation",
  failed: "Check failed",
  partial: "Incomplete data",
  unknown: "Unknown",
  off: "Off",
  client_active: "Client active",
  server_active: "Server active",
  both_active: "Client and server active",
  tunnel_only: "Tunnel only",
  blocked: "Traffic blocked",
  primary: "Primary exit",
  backup: "Backup exit active",
  no_exit: "No confirmed exit",
};
export const readers = {
  sysfs: "Kernel link",
  roles: "Installed roles",
  metrics: "Metrics collector",
  profile: "WAN profile",
  monitor: "Connectivity monitor",
  wireguard: "WireGuard status",
  group: "Group controller",
};
type Observation = {
  source: keyof typeof readers;
  state: keyof typeof observations;
  at?: string;
  ttl_seconds: number;
  fresh: boolean;
};
type Port = {
  device: string;
  carrier: boolean | null;
  speed_mbps: number | null;
};
export type Overview = {
  at: string;
  sources: Record<string, Observation>;
  ports: Partial<Record<"wan" | "lan" | "management", Port>>;
  limited: boolean;
};
export const sourceNames = [
  ["wan_link", "WAN port"],
  ["lan_link", "LAN port"],
  ["management_link", "Management port"],
  ["dns", "WAN DNS check"],
  ["internet", "WAN target"],
  ["services", "Sampled services"],
  ["roles", "Port assignments"],
  ["wan", "WAN profile"],
  ["metrics", "System resources"],
  ["clients", "LAN IPs with counters"],
  ["vpn", "VPN"],
  ["guard", "Kill Switch"],
  ["reserve", "Group reserve"],
] as const;

export type SourceId = (typeof sourceNames)[number][0];

export function observationState(
  snapshot: Overview,
  lost: boolean,
  id: string,
) {
  const item = snapshot.sources[id];
  if (!item || !Object.hasOwn(observations, item.state)) return "unavailable";
  if (lost || (item.at && !item.fresh)) return "stale";
  return item.state;
}
