import { matchRoutes } from "react-router";

export const groups = [
  "Observation",
  "Network",
  "Traffic and protection",
  "Services",
  "Administration",
] as const;

type Group = (typeof groups)[number];
// These are presentations before sign-in. Only the server grants access.
type GuestView = "health" | "ports" | "dashboard" | "locked";

function section<Path extends string>(
  path: Path,
  title: string,
  group: Group,
  guest: GuestView = "locked",
) {
  return { path, title, group, guest, caseSensitive: true };
}

// Keep the classic menu order and the canonical URLs independent of grouping.
export const sections = {
  overview: section("/", "Overview", "Observation", "health"),
  internet: section("/internet", "Internet", "Network", "ports"),
  lan: section("/lan", "LAN", "Network"),
  devices: section("/devices", "Devices", "Network"),
  firewall: section("/firewall", "Firewall", "Traffic and protection"),
  routing: section("/routing", "Routing", "Traffic and protection"),
  proxy: section("/proxy", "Proxy", "Traffic and protection"),
  vpn: section("/vpn", "VPN", "Traffic and protection"),
  monitoring: section("/monitoring", "Monitoring", "Observation", "dashboard"),
  services: section("/services", "Services", "Services", "dashboard"),
  ddns: section("/ddns", "DDNS", "Services"),
  mqtt: section("/mqtt", "MQTT", "Services"),
  containers: section("/containers", "Containers", "Services"),
  diagnostics: section("/diagnostics", "Diagnostics", "Observation"),
  system: section("/system", "System", "Administration"),
};

export const pages = Object.values(sections);

export function sectionAt(pathname: string) {
  return matchRoutes(pages, pathname)?.at(-1)?.route;
}

// Identity stays in memory. DeviceLink places only an opaque reference in history.
export const deviceTargets = {
  firewall: sections.firewall.path,
  routing: sections.routing.path,
  internet: sections.internet.path,
  vpn: sections.vpn.path,
};

export function acceptsDevice(path: string | undefined) {
  return Object.values(deviceTargets).some((target) => target === path);
}

export function portClientLink(id: string) {
  return sections.devices.path + "?" + new URLSearchParams({ igd: id });
}

export function portClientId(search: string) {
  return new URLSearchParams(search).get("igd") ?? "";
}

export function ruleAnchor(id: string) {
  return "path-rule-" + id;
}
