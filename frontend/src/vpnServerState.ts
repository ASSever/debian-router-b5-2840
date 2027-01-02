import type { Panel, Peer } from "./vpn";
import { different } from "./drafts";

export type GrantTarget = Pick<Peer, "name" | "allowed_ip" | "zone" | "target">;
export type Edit =
  | { action: "configure"; server: { address: string; endpoint: string } }
  | { action: "add" | "revoke"; peer: GrantTarget };

const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const address = (s: string) =>
  typeof s === "string" &&
  ipv4.test(s) &&
  s.split(".").every((n) => Number(n) < 256 && n === String(Number(n)));
const host = (s: string, suffix: string) =>
  typeof s === "string" &&
  s.endsWith(suffix) &&
  address(s.slice(0, -suffix.length));
const counter = (n: number) => Number.isSafeInteger(n) && n >= 0;

export function validServer(s: Panel["server"]) {
  if (
    !s ||
    !Array.isArray(s.peers) ||
    s.peers.length > 32 ||
    typeof s.kernel !== "boolean" ||
    typeof s.wireguard_tools !== "boolean" ||
    typeof s.revision !== "string" ||
    typeof s.active !== "boolean" ||
    typeof s.stale !== "boolean"
  )
    return false;
  if (s.server === undefined)
    return !s.active && s.peers.length === 0 && s.revision === "initial";
  if (
    !s.server ||
    !host(s.server.address, "/24") ||
    typeof s.server.endpoint !== "string" ||
    !/^\d+\.\d+\.\d+\.\d+:\d{1,5}$/.test(s.server.endpoint)
  )
    return false;
  const [ip, port] = s.server.endpoint.split(":");
  if (
    !address(ip) ||
    Number(port) < 1024 ||
    Number(port) > 65535 ||
    !/^[a-f0-9]{32}(-active)?$/.test(s.revision) ||
    s.active !== s.revision.endsWith("-active")
  )
    return false;
  const names = new Set<string>(),
    ips = new Set<string>();
  return s.peers.every((p) => {
    if (
      !p ||
      typeof p.name !== "string" ||
      !/^[a-z][a-z0-9-]{0,23}$/.test(p.name) ||
      names.has(p.name) ||
      ips.has(p.allowed_ip) ||
      !host(p.allowed_ip, "/32") ||
      !address(p.target) ||
      !["lan", "wan"].includes(p.zone) ||
      typeof p.exportable !== "boolean" ||
      !counter(p.handshake_unix) ||
      !counter(p.rx) ||
      !counter(p.tx)
    )
      return false;
    names.add(p.name);
    ips.add(p.allowed_ip);
    return true;
  });
}

export function target({ name, allowed_ip, zone, target }: GrantTarget) {
  return { name, allowed_ip, zone, target };
}
export function serverLocked(state: Panel) {
  const { server, client } = state;
  return (
    state.restricted ||
    server.active ||
    server.stale ||
    client.active ||
    client.stale ||
    client.kill_switch === "unknown"
  );
}
export function mayIssue(state: Panel, peer: Peer) {
  return (
    !state.restricted &&
    !state.server.stale &&
    !state.client.stale &&
    peer.exportable &&
    state.server.peers.includes(peer)
  );
}
export function observedEdit(previous: Panel, after: Panel, edit: Edit) {
  const before = previous.server,
    s = after.server;
  if (
    serverLocked(after) ||
    before.revision === s.revision ||
    previous.revision === after.revision
  )
    return false;
  if (edit.action === "configure")
    return (
      !before.server && !s.peers.length && !different(s.server, edit.server)
    );
  if (different(s.server, before.server)) return false;
  const unaffected = before.peers.filter((p) => p.name !== edit.peer.name);
  if (
    !unaffected.every((p) =>
      s.peers.some(
        (q) =>
          !different(target(p), target(q)) && p.exportable === q.exportable,
      ),
    )
  )
    return false;
  if (edit.action === "revoke")
    return (
      unaffected.length === before.peers.length - 1 &&
      s.peers.length === unaffected.length
    );
  return (
    unaffected.length === before.peers.length &&
    s.peers.length === unaffected.length + 1 &&
    s.peers.some((p) => p.exportable && !different(target(p), edit.peer))
  );
}
