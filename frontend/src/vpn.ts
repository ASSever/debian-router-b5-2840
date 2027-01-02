import { ApiError } from "./api";

export type Selection = {
  mac: string;
  ipv4: string;
  ipv6: string;
  mode: "kill" | "fallback";
};
export type Profile = {
  endpoint: string;
  allowed_ips: string;
  dns: string;
  tunnel4: string;
  tunnel6: string;
  keepalive: number;
  selected: Selection;
};
export type LinkState = { active: boolean; stale: boolean; revision: string };
type Counters = { rx: number; tx: number };
export type Peer = Counters & {
  name: string;
  allowed_ip: string;
  zone: string;
  target: string;
  handshake_unix: number;
  exportable: boolean;
};
export type Panel = {
  revision: string;
  observed_at: string;
  restricted: boolean;
  block_reason?: string;
  startup: { mode: string; role: string };
  server: LinkState & {
    kernel: boolean;
    wireguard_tools: boolean;
    server?: { address: string; endpoint: string };
    peers: Peer[];
  };
  client: LinkState &
    Counters & {
      handshake_age_seconds: number | null;
      profile?: Profile;
      preshared_key_set: boolean;
      resolver: string;
      probe: string;
      kill_switch: string;
      ipv6_policy: string;
      dns_source: string;
    };
};

export const actions = {
  "client-import": "Save client profile",
  "client-edit": "Update selected device",
  "client-rollback": "Restore previous client profile",
  "client-protect": "Block direct traffic",
  "client-enable": "Start client",
  "client-disable": "Stop client",
  "client-auto": "Start client at boot",
  "server-auto": "Start server at boot",
  "startup-cancel": "Cancel automatic start",
  "client-fallback": "Switch to direct traffic",
  "client-unprotect": "Remove block and allow direct traffic",
  enable: "Start server",
  disable: "Stop server",
};
export type Action = keyof typeof actions;
export type Receipt = {
  ticket: string;
  action: Action;
  revision: string;
  expires_seconds: number;
  preview?: {
    profile: Profile;
    preshared_key_set: boolean;
    resolver_required: boolean;
    runtime_format: boolean;
  };
};
export function direct(action: Action) {
  return action === "client-unprotect" || action === "client-fallback";
}
export function failure(e: unknown) {
  if (e instanceof ApiError) {
    if (e.code === "vpn_management_client")
      return "Use another device to manage the router before protecting this client.";
    if (e.code === "vpn_restricted")
      return "Maintenance mode. Only stop and cancel automatic start are available.";
    if (e.status === 409)
      return "Reload VPN status. Check the revision, active role and pending network changes.";
    if (e.status === 403) return "Authorization failed. Confirm again.";
    if (e.status === 429) return "Too many attempts. Try later.";
    if (e.status === 400) return "Check the addresses, name and profile.";
  }
  return "VPN unavailable. Reload before editing.";
}
