export type Entry = {
  id: string;
  installed: boolean;
  enabled: string;
  active: boolean;
  failed: boolean;
  state: string;
  dependencies: string[];
  actions: string[];
  revision: string;
};
export type Choice = { entry: Entry; action: string };
export const actionNames: Record<string, string> = {
  start: "Start",
  stop: "Stop",
  restart: "Restart",
  enable: "Enable on boot",
  disable: "Disable on boot",
};
const serviceFiles: Record<string, string> = {
  api: "debian-router-api.service",
  agent: "debian-router-agent.service",
  network: "systemd-networkd.service",
  "lan-dns": "debian-router-lan-dnsmasq.service",
  proxy: "debian-router-sing-box.service",
  zapret: "debian-router-zapret.service",
  monitor: "debian-router-monitor.service",
  failover: "debian-router-failover.service",
  recovery: "debian-router-recovery.service",
  mqtt: "debian-router-mqtt.service",
  ddns: "debian-router-ddns.service",
  metrics: "debian-router-metrics.service",
  pppoe: "debian-router-pppoe.service",
  ssh: "ssh.service",
};
export const monitorUnit = serviceFiles.monitor;
export function knownService(id: unknown): id is string {
  return (
    typeof id === "string" &&
    (id === "management" || Object.hasOwn(serviceFiles, id))
  );
}
// The management interface can change. Resolve only against the current
// journal allowlist and never substitute a different service.
export function resolveService(id: string, units: string[]) {
  if (id === "management") {
    const candidates = units.filter((x) => x.startsWith("ifup@"));
    return candidates.length === 1 ? candidates[0] : "";
  }
  return units.find((x) => x === serviceFiles[id]) ?? "";
}
function validEntry(value: unknown): value is Entry {
  if (!value || typeof value !== "object") return false;
  const e = value as Entry;
  return (
    typeof e.id === "string" &&
    /^[a-z][a-z0-9-]{0,62}$/.test(e.id) &&
    typeof e.installed === "boolean" &&
    typeof e.active === "boolean" &&
    typeof e.failed === "boolean" &&
    typeof e.enabled === "string" &&
    /^[a-z-]{1,24}$/.test(e.enabled) &&
    typeof e.state === "string" &&
    [
      "active",
      "inactive",
      "failed",
      "activating",
      "deactivating",
      "reloading",
      "maintenance",
      "refreshing",
      "unavailable",
      "missing",
    ].includes(e.state) &&
    e.active === (e.state === "active") &&
    e.failed === (e.state === "failed") &&
    Array.isArray(e.dependencies) &&
    e.dependencies.every((x) => typeof x === "string") &&
    Array.isArray(e.actions) &&
    e.actions.every((x) => typeof x === "string") &&
    typeof e.revision === "string" &&
    /^[a-f0-9]{64}$/.test(e.revision)
  );
}
export function registry(value: unknown): Entry[] {
  if (
    !Array.isArray(value) ||
    !value.length ||
    !value.every(validEntry) ||
    new Set(value.map((x) => x.id)).size !== value.length
  )
    throw Error();
  return value;
}
export function allowed(entry: Entry) {
  if (
    entry.id !== "monitor" ||
    !entry.installed ||
    !["enabled", "disabled"].includes(entry.enabled) ||
    !["active", "inactive", "failed"].includes(entry.state)
  )
    return [];
  const expected = [
    ...(entry.active ? ["stop", "restart"] : ["start"]),
    entry.enabled === "enabled" ? "disable" : "enable",
  ];
  return expected.filter((name) => entry.actions.includes(name));
}
export function accepted(value: unknown, { entry, action }: Choice): Entry {
  if (
    !validEntry(value) ||
    value.id !== "monitor" ||
    !value.installed ||
    !allowed(value).length ||
    value.revision === entry.revision
  )
    throw Error();
  const boot = action === "enable" || action === "disable";
  const state = boot ? entry.state : action === "stop" ? "inactive" : "active";
  const enabled = boot ? action + "d" : entry.enabled;
  if (value.state !== state || value.enabled !== enabled) throw Error();
  return value;
}
