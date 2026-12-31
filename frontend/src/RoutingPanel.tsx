import { useDraftBaseline } from "./drafts";
import PanelReadNotice from "./PanelReadNotice";
import { usePanelRead } from "./usePanelRead";
import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useCallback, useState, type FormEvent } from "react";
import type { FirewallTransaction } from "./FirewallRulesPanel";
import IPv6Diagnostics, { type IPv6Observation } from "./IPv6Diagnostics";

import PathPolicies, {
  PathResults,
  type PathPolicy,
  type PathStatus,
} from "./PathPolicies";
import BackupFields, {
  BackupInfo,
  type BackupConfig,
  type BackupObservation,
  type SparePort,
} from "./BackupWAN";
import RoutingTable, { type RoutingTableData } from "./RoutingTable";
const endpoint = "/api/network/routing";
const emptyIPv6 = { wan_address: "", wan_gateway: "", lan_prefix: "" };

type Route = {
  destination: string;
  gateway: string;
  metric?: number;
  interface?: string;
  comment?: string;
};
type Config = {
  backup_wan?: BackupConfig;
  paths?: PathPolicy[];
  revision?: string;
  ipv6_auto?: boolean;
  ipv6_ula?: boolean;
  routes: Route[];
  ipv6: typeof emptyIPv6 | null;
};
export type Status = RoutingTableData & {
  backup_ports?: SparePort[];
  backup_status?: BackupObservation;
  path_segments?: string[];
  path_status?: PathStatus[];
  revision: string;
  config: Config;
  ipv6_active: boolean;
  ipv6_diagnostics?: IPv6Observation;
};
type Row = Route & { id: number };

async function request<T>(api: ApiRequest, config: Config): Promise<T> {
  const response = await api(endpoint, {
    timeoutMs: 20_000,
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(config),
  });
  const data = await response.json();
  if (!response.ok) {
    const errors: Record<string, string> = {
      invalid_routing:
        "Check the destination prefixes and gateways. Use a separate /64 for LAN IPv6.",
      routing_overlap: "The route or IPv6 prefix overlaps a connected network.",
      routing_gateway_unreachable:
        "Check the IPv4 next hop or the IPv6CP peer address on PPPoE.",
      routing_requires_wan:
        "Check the active WAN and MTU. PPPoE requires IPv6CP.",
      routing_revision_conflict:
        "Routing settings changed. Reload before applying.",
      routing_resources_in_use:
        "The route or routing resources are already in use.",
      network_change_pending: "Finish the current network change first.",
    };
    throw new Error(errors[data.error] ?? "Routing settings are unavailable.");
  }
  return data;
}

export default function RoutingPanel({
  diagnosticsOnly = false,
  readOnly,
  onPending,
}: {
  diagnosticsOnly?: boolean;
  readOnly: boolean;
  onPending(value: FirewallTransaction): void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [routes, setRoutes] = useState<Row[]>();
  const [backup, setBackup] = useState<BackupConfig>();
  const [original, setOriginal] = useState<BackupConfig>();
  const [paths, setPaths] = useState<PathPolicy[]>([]);
  const [segments, setSegments] = useState<string[]>(["lan"]);
  const [ula, setULA] = useState(false);
  const [ipv6, setIPv6] = useState(emptyIPv6);
  const [auto, setAuto] = useState(false);
  const [revision, setRevision] = useState<string>();
  const [enabled, setEnabled] = useState(false);
  const [observed, setObserved] = useState<Status>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  useDraftBaseline(!!routes && !diagnosticsOnly, {
    routes: routes?.map(({ id, ...fields }) => {
      void id;
      return fields;
    }),
    backup,
    paths,
    ula,
    ipv6,
    auto,
    enabled,
  });
  const receive = useCallback((value: Status, initial: boolean) => {
    const { config } = value;
    if (
      !Array.isArray(config?.routes) ||
      (value.observed_routes != null && !Array.isArray(value.observed_routes))
    )
      throw new Error("Invalid routing data");
    // A diagnostic refresh must not replace the draft or its original revision.
    if (initial) {
      setRoutes(config.routes.map((route, id) => ({ ...route, id })));
      setBackup(config.backup_wan);
      setOriginal(config.backup_wan);
      setPaths(config.paths ?? []);
      setSegments(value.path_segments ?? ["lan"]);
      setIPv6(config.ipv6 ?? emptyIPv6);
      setEnabled(config.ipv6 !== null);
      setAuto(!!config.ipv6_auto);
      setULA(!!config.ipv6_ula);
      setRevision(value.revision);
    }
    setObserved(value);
  }, []);
  const read = usePanelRead(endpoint, receive);
  const snapshot = read.error ? undefined : observed;
  const refreshing = read.loading;
  const refresh = read.refresh;
  const blocked = readOnly || busy || refreshing || !!read.error;

  function editRoute(
    row: Row,
    field: keyof Route,
    value: string | number | undefined,
  ) {
    setRoutes((current) =>
      current?.map((route) =>
        route.id === row.id ? { ...route, [field]: value } : route,
      ),
    );
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!routes || blocked) return;
    setBusy(true);
    setMessage("");
    try {
      onPending(
        await request<FirewallTransaction>(api, {
          ...(backup && { backup_wan: backup }),
          ...(paths.length > 0 && { paths }),
          routes: routes.map(
            ({ destination, gateway, metric, interface: output, comment }) => ({
              metric: metric ?? 26,
              interface: output ?? "wan",
              comment: comment?.trim(),
              destination: destination.trim(),
              gateway: gateway.trim(),
            }),
          ),
          revision,
          ipv6_auto: auto,
          ...(auto && ula && { ipv6_ula: true }),
          ipv6: enabled
            ? {
                wan_address: ipv6.wan_address.trim(),
                wan_gateway: ipv6.wan_gateway.trim(),
                lan_prefix: ipv6.lan_prefix.trim(),
              }
            : null,
        }),
      );
    } catch (error) {
      setMessage(knownMessage(error, "Could not apply routing settings."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label={t("Static routes and IPv6")}>
      <h4>{t("Static routes and IPv6")}</h4>
      <PanelReadNotice
        read={read}
        loading="Loading routing settings…"
        failure={
          routes
            ? "Could not refresh IPv6 diagnostics."
            : "Could not load routing settings."
        }
        empty={
          snapshot?.observed_routes?.length === 0
            ? "No routes in the kernel table."
            : undefined
        }
        refresh="Refresh routing data"
        stale={!!routes}
        busy={busy}
      />
      {routes && (
        <section aria-label={t("IPv6 diagnostics")} aria-busy={refreshing}>
          <h5>{t("IPv6 diagnostics")}</h5>
          {snapshot?.ipv6_diagnostics && (
            <IPv6Diagnostics
              data={snapshot.ipv6_diagnostics}
              active={snapshot.ipv6_active}
              configured={
                snapshot.config.ipv6 !== null || !!snapshot.config.ipv6_auto
              }
            />
          )}
          <button
            type="button"
            className="refresh-button"
            disabled={busy || read.blocked}
            onClick={() => void refresh()}
          >
            {t("Refresh IPv6 diagnostics")}
          </button>
        </section>
      )}
      {snapshot && (
        <BackupInfo
          ports={snapshot.backup_ports ?? []}
          configured={snapshot.config.backup_wan}
          status={snapshot.backup_status}
          refresh={() => void refresh()}
          disabled={busy || read.blocked}
        />
      )}
      {!!snapshot?.config.paths?.length && (
        <section aria-busy={refreshing}>
          <h5>{t("Observed routing policies")}</h5>
          <PathResults results={snapshot.path_status} />
          <button
            type="button"
            className="refresh-button"
            disabled={busy || read.blocked}
            onClick={() => void refresh()}
          >
            {t("Refresh paths")}
          </button>
        </section>
      )}
      {snapshot && snapshot.observed_routes !== undefined && (
        <RoutingTable data={snapshot} />
      )}
      {routes && !diagnosticsOnly && (
        <form onSubmit={(event) => void apply(event)}>
          <fieldset disabled={blocked}>
            <legend>{t("LAN routes via WAN")}</legend>
            <p>
              {t("Enter a destination prefix and a next hop on the WAN link.")}
            </p>
            {routes.map((route, index) => (
              <fieldset key={route.id}>
                <legend>
                  {t("Static route") + " "}
                  {index + 1}
                </legend>
                <div className="static-wan-fields">
                  <label className="static-wan-field">
                    {t("Destination prefix")}
                    <input
                      required
                      value={route.destination}
                      onChange={(event) =>
                        editRoute(route, "destination", event.target.value)
                      }
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("Next hop")}
                    <input
                      required
                      value={route.gateway}
                      onChange={(event) =>
                        editRoute(route, "gateway", event.target.value)
                      }
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("Metric")}
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={route.metric ?? ""}
                      placeholder="26"
                      onChange={(e) =>
                        editRoute(
                          route,
                          "metric",
                          e.target.value === ""
                            ? undefined
                            : e.target.valueAsNumber,
                        )
                      }
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("Outgoing interface")}
                    <select
                      value={route.interface ?? "wan"}
                      onChange={(e) =>
                        editRoute(route, "interface", e.target.value)
                      }
                    >
                      <option value="wan">{t("Active WAN")}</option>
                      <option value="ethernet">Ethernet</option>
                      <option value="wan-vlan">WAN VLAN</option>
                      <option value="pppoe">PPPoE</option>
                    </select>
                  </label>
                  <label className="static-wan-field">
                    {t("Route comment")}
                    <input
                      maxLength={96}
                      value={route.comment ?? ""}
                      onChange={(e) =>
                        editRoute(route, "comment", e.target.value)
                      }
                    />
                  </label>
                </div>
                <p>
                  {t(
                    "The default metric is 26. Values 11, 12 and 32767 are reserved.",
                  )}
                </p>
                <button
                  type="button"
                  className="danger-button"
                  onClick={() =>
                    setRoutes(routes.filter((item) => item.id !== route.id))
                  }
                >
                  {t("Remove route")}
                </button>
              </fieldset>
            ))}
            <button
              type="button"
              className="refresh-button"
              disabled={routes.length >= 24}
              onClick={() =>
                setRoutes([
                  ...routes,
                  {
                    id: Math.max(-1, ...routes.map((route) => route.id)) + 1,
                    destination: "",
                    gateway: "",
                  },
                ])
              }
            >
              {t("Add static route")}
            </button>
          </fieldset>
          <fieldset disabled={blocked}>
            <BackupFields
              ports={original ? [original] : (snapshot?.backup_ports ?? [])}
              value={backup}
              change={setBackup}
            />
          </fieldset>
          <fieldset disabled={blocked}>
            <PathPolicies rows={paths} segments={segments} setRows={setPaths} />
          </fieldset>
          <fieldset disabled={blocked}>
            <legend>{t("Routed IPv6")}</legend>
            <label>
              <input
                type="checkbox"
                checked={auto}
                onChange={(event) => {
                  setAuto(event.target.checked);
                  setEnabled(false);
                }}
              />
              {t(
                "Automatic IPv6 on Ethernet, VLAN or PPPoE (SLAAC and DHCPv6-PD)",
              )}
            </label>
            {auto && (
              <>
                <label>
                  <input
                    type="checkbox"
                    checked={ula}
                    onChange={(event) => setULA(event.target.checked)}
                  />
                  {t("Generate local IPv6 prefixes (ULA) for LAN and VLANs")}
                </label>
                <p>
                  {t(
                    "Each segment needs a delegated /64 for Internet access. Remove static IPv6 routes before switching.",
                  )}
                </p>
              </>
            )}
            <label>
              <input
                type="checkbox"
                checked={enabled}
                onChange={(event) => {
                  setEnabled(event.target.checked);
                  setAuto(false);
                }}
              />
              {t("Enable static IPv6")}
            </label>
            {enabled && (
              <div className="static-wan-fields">
                <label className="static-wan-field">
                  {t("WAN IPv6 address / prefix")}
                  <input
                    required
                    value={ipv6.wan_address}
                    onChange={(event) =>
                      setIPv6({ ...ipv6, wan_address: event.target.value })
                    }
                  />
                </label>
                <label className="static-wan-field">
                  {t("WAN IPv6 next hop")}
                  <input
                    required
                    value={ipv6.wan_gateway}
                    onChange={(event) =>
                      setIPv6({ ...ipv6, wan_gateway: event.target.value })
                    }
                  />
                </label>
                <p>
                  {t(
                    "Enter a link-local gateway without %interface. B5 uses the active WAN.",
                  )}
                </p>
                <label className="static-wan-field">
                  {t("Routed LAN IPv6 prefix /64")}
                  <input
                    required
                    value={ipv6.lan_prefix}
                    onChange={(event) =>
                      setIPv6({ ...ipv6, lan_prefix: event.target.value })
                    }
                  />
                </label>
              </div>
            )}
            {!auto && (
              <p>
                {t(
                  "Provide a LAN prefix routed to this B5 by the upstream router. LAN clients use SLAAC.",
                )}
              </p>
            )}
          </fieldset>
          <button type="submit" className="primary-button" disabled={blocked}>
            {t("Apply routing temporarily")}
          </button>
        </form>
      )}
      {message && (
        <p className="static-wan-feedback" role="alert">
          <span aria-hidden="true">⚠ </span>
          {t(message)}
        </p>
      )}
    </section>
  );
}
