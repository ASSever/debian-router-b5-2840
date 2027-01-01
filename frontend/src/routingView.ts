import type { Translate } from "./locale";
import type { Status, Route } from "./RoutingPanel";
import type { ObservedRoute } from "./RoutingTable";
import type { SparePort } from "./BackupWAN";
import type { PathPolicy } from "./PathPolicies";

export function validEntry(row: ObservedRoute) {
  return (
    !!row &&
    ["IPv4", "IPv6"].includes(row.family) &&
    [
      row.destination,
      row.interface,
      row.table,
      row.protocol,
      row.scope,
      row.type,
    ].every((v) => typeof v === "string") &&
    (row.device === undefined || typeof row.device === "string") &&
    (row.gateway === undefined || typeof row.gateway === "string") &&
    Number.isInteger(row.metric)
  );
}
function port(p: SparePort) {
  return (
    !!p &&
    typeof p.device === "string" &&
    typeof p.device_id === "string" &&
    /^port-[a-f0-9]{32}$/.test(p.device_id)
  );
}
export function checkRouting(value: Status) {
  const config = value?.config,
    ip = config?.ipv6,
    spare = config?.backup_wan;
  const ports = value?.backup_ports ?? [],
    paths = config?.paths ?? [],
    segments = value?.path_segments ?? ["lan"];
  const observed = value?.observed_routes;
  const v6 = value?.ipv6_diagnostics;
  if (
    (value?.revision !== undefined && typeof value.revision !== "string") ||
    (value?.ipv6_active !== undefined &&
      typeof value.ipv6_active !== "boolean") ||
    !Array.isArray(config?.routes) ||
    config.routes.length > 24 ||
    !config.routes.every(
      (r) =>
        r &&
        typeof r.destination === "string" &&
        typeof r.gateway === "string" &&
        (r.comment === undefined || typeof r.comment === "string") &&
        (r.interface === undefined ||
          ["wan", "wan-vlan", "ethernet", "pppoe", ""].includes(r.interface)) &&
        (r.metric === undefined || Number.isInteger(r.metric)),
    ) ||
    (ip !== null &&
      (!ip ||
        config.ipv6_auto ||
        ![ip.wan_address, ip.wan_gateway, ip.lan_prefix].every(
          (field) => typeof field === "string",
        ))) ||
    ![config.ipv6_auto, config.ipv6_ula].every(
      (field) => field === undefined || typeof field === "boolean",
    ) ||
    !Array.isArray(ports) ||
    !ports.every(port) ||
    new Set(ports.map((p) => p.device)).size !== ports.length ||
    !Array.isArray(paths) ||
    paths.length > 8 ||
    !paths.every(
      (p) =>
        p &&
        Number.isInteger(p.priority) &&
        typeof p.destination === "string" &&
        ["direct", "alternate"].includes(p.path),
    ) ||
    !Array.isArray(segments) ||
    !segments.every((s) => typeof s === "string") ||
    (spare !== undefined &&
      (!port(spare) ||
        typeof spare.address !== "string" ||
        typeof spare.gateway !== "string")) ||
    (observed != null &&
      (!Array.isArray(observed) ||
        observed.length > 512 ||
        !observed.every(validEntry))) ||
    (value.backup_status &&
      (!["primary", "backup", "offline"].includes(value.backup_status.active) ||
        !Number.isInteger(value.backup_status.recovery))) ||
    (value.path_status &&
      (!Array.isArray(value.path_status) ||
        !value.path_status.every(
          (p) => p && ["direct", "alternate", "block"].includes(p.selected),
        ))) ||
    (v6 &&
      (![
        v6.wan_addresses,
        v6.wan_defaults,
        v6.lan_defaults,
        v6.lan_prefixes,
      ].every(
        (a) =>
          a == null ||
          (Array.isArray(a) && a.every((s) => typeof s === "string")),
      ) ||
        !Array.isArray(v6.segments ?? []) ||
        v6.segments?.some(
          (s) =>
            !s ||
            typeof s.device !== "string" ||
            !Number.isInteger(s.subnet_id) ||
            typeof s.ready !== "boolean",
        ) ||
        (v6.lease && typeof v6.lease.prefix !== "string")))
  )
    throw new Error("Invalid routing data");
}
export function routingReady(s: Status) {
  // Static readiness is observed by the same kernel check as confirmation.
  // Automatic mode can legitimately wait for a delegated prefix.
  if (s.config.ipv6 && s.ipv6_active !== true) return false;
  return (
    !s.config.backup_wan ||
    !!(
      s.backup_status &&
      s.backup_status.secondary === "ok" &&
      s.backup_status.active !== "offline"
    )
  );
}
export function routeIssue(
  t: Translate,
  routes: Route[],
  paths: PathPolicy[],
  hasIPv6: boolean,
  automatic: boolean,
  backup?: SparePort,
  ports: SparePort[] = [],
) {
  if (backup) {
    if (hasIPv6 || automatic || routes.length || paths.length)
      return t(
        "Backup WAN requires IPv6 routing, static routes and path rules to be off.",
      );
    if (
      !ports.some(
        (p) => p.device === backup.device && p.device_id === backup.device_id,
      )
    )
      return t(
        "The selected spare port is no longer available. Review its identity.",
      );
  }
  for (const [index, r] of routes.entries()) {
    const number = index + 1;
    if ([11, 12, 32767].includes(r.metric ?? 26))
      return t("Route {number} uses a reserved metric.", { number });
    if (new TextEncoder().encode(r.comment?.trim() ?? "").length > 96)
      return t("Route {number} exceeds 96 UTF-8 bytes in the comment.", {
        number,
      });
    if (
      r.destination.trim() &&
      r.gateway.trim() &&
      r.destination.includes(":") !== r.gateway.includes(":")
    )
      return t("Route {number} needs a next hop of the same address family.", {
        number,
      });
    if (r.destination.includes(":") && !hasIPv6)
      return t("Route {number} requires a static IPv6 profile.", { number });
  }
  if (new Set(paths.map((p) => p.priority)).size !== paths.length)
    return t("Choose a different priority for each policy.");
  return "";
}
