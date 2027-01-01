import { useCallback, useState } from "react";
import type { Status } from "./FirewallPanel";
import { useLocale } from "./locale";
import PanelReadNotice from "./PanelReadNotice";
import type { RoutingTableData } from "./RoutingTable";
import { usePanelRead } from "./usePanelRead";
import "./firewallZones.css";

export type Zone = {
  name: string;
  interfaces: string[];
  role?: "guest" | "iot";
  input: string;
  forward: string;
};

const input = new Map([
  ["allow", "Local services"],
  ["services", "Replies, DHCP and ICMPv6. No management."],
  ["dhcp_dns", "DHCP and DNS"],
  ["local_policy", "Local policy. LAN gateway protected."],
]);

const forward = new Map([
  ["wan", "WAN with IPv4 NAT"],
  ["wan_only", "WAN only by default"],
  ["reply_or_dnat", "Replies and allowed forwards"],
  ["deny", "Forwarding blocked"],
  ["local_policy", "No forwarding through LAN or WAN"],
]);

function Routes() {
  const { t } = useLocale();
  const [data, setData] = useState<RoutingTableData>();
  const receive = useCallback((value: RoutingTableData) => {
    const rows = value?.observed_routes;
    if (
      !Array.isArray(rows) ||
      !rows.every(
        (r) =>
          r &&
          typeof r.type === "string" &&
          typeof r.table === "string" &&
          typeof r.destination === "string" &&
          typeof r.family === "string" &&
          (r.device == null || typeof r.device === "string") &&
          (r.gateway == null || typeof r.gateway === "string") &&
          Number.isInteger(r.metric),
      )
    )
      throw new Error("Missing kernel routes");
    setData(value);
  }, []);
  const read = usePanelRead("/api/network/routing", receive);
  const rows = data?.observed_routes?.filter(
    (r) =>
      r.table === "24224" ||
      (r.table === "main" && r.destination === "default"),
  );
  return (
    <section className="zone-routes" aria-label={t("Client routes")}>
      <p>
        {t(
          "Kernel snapshot of LAN table 24224 and main default routes. A default route may belong to management.",
        )}
      </p>
      <PanelReadNotice
        read={read}
        loading="Reading client routes…"
        failure="Client routes are unavailable."
        refresh="Refresh client routes"
        stale={!!data}
      />
      {data?.routes_truncated && (
        <p role="status">{t("The kernel route list was truncated.")}</p>
      )}
      {rows &&
        !read.denied &&
        (rows.length ? (
          <ul tabIndex={0} aria-label={t("Client routes")}>
            {rows.map((r, i) => (
              <li key={i}>
                <strong>
                  {r.table} · {r.family} · {r.type}
                </strong>{" "}
                <code>
                  {r.destination} → {r.gateway || "—"} · {r.device || "—"}
                </code>{" "}
                <span>
                  {t("Metric")} {r.metric}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p>{t("No matching routes in this snapshot.")}</p>
        ))}
    </section>
  );
}

export default function FirewallZones({
  status,
  stale,
}: {
  status: Status;
  stale: boolean;
}) {
  const { t } = useLocale();
  const [open, setOpen] = useState(false);
  const { enabled, wan, zones, zones_active, zone_revision, pending } = status;
  const active =
    enabled && zones_active && zone_revision === 1 && !!zones?.length;
  const policy = !enabled
    ? "Firewall profile off"
    : active
      ? "Zone set detected in nftables"
      : zone_revision === 0 && !zones_active && zones?.length
        ? "Legacy firewall policy"
        : "Firewall zone policy unavailable";
  return (
    <div className="firewall-zones">
      <dl className="zone-state">
        <div>
          <dt>{t("Firewall and IPv4 NAT")}</dt>
          <dd>
            {t(
              pending
                ? "Temporary settings"
                : enabled
                  ? "Profile configured"
                  : "Firewall profile off",
            )}
          </dd>
        </div>
        <div>
          <dt>{t("Selected WAN")}</dt>
          <dd>
            <code>{wan || "—"}</code>
          </dd>
        </div>
        <div>
          <dt>
            {t("Zone revision")} · {zone_revision ?? "—"}
          </dt>
          <dd>{t(policy)}</dd>
        </div>
      </dl>
      {!wan && (
        <p className="zone-caution">
          {t(
            "No WAN route selected. Check the IPv4 gateway and the backup link.",
          )}
        </p>
      )}
      {!enabled && (
        <p>
          {t(
            "First use requires a confirmed LAN, a WAN default route and a free policy table. Management protection remains separate.",
          )}
        </p>
      )}
      {active && (
        <p>
          {t(
            "The zone set alone cannot verify all rules. Test permitted and blocked traffic with new connections.",
          )}
        </p>
      )}
      {enabled && !active && (
        <p className="zone-caution">
          {t(
            "Zone defaults are not confirmed in the kernel. Check LAN, WAN and installed rules.",
          )}
        </p>
      )}
      {!!zones?.length && (
        <div>
          <h4>{t("Firewall zones")}</h4>
          <p>
            {t(
              "Base policy by interface. Device rules, inter-zone rules and forwarding exceptions can change the result.",
            )}
          </p>
          <ul aria-label={t("Firewall zones")} className="zone-matrix">
            {zones.map((zone) => (
              <li key={zone.name}>
                <div>
                  <strong>
                    {zone.name === "management"
                      ? t("Management zone")
                      : zone.name === "unknown"
                        ? t("Unknown zone")
                        : zone.name.toUpperCase()}
                  </strong>
                  {zone.role && (
                    <small>
                      {t(zone.role === "guest" ? "Guest VLAN" : "IoT VLAN")}
                    </small>
                  )}
                  <code>{zone.interfaces.join(", ") || "—"}</code>
                </div>
                <div>
                  <small>{t("Input to router")}</small>
                  {t(input.get(zone.input) ?? "Unknown policy")}
                </div>
                <div>
                  <small>{t("Forwarding policy")}</small>
                  {t(forward.get(zone.forward) ?? "Unknown policy")}
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div>
        <button
          type="button"
          className="refresh-button"
          aria-expanded={open}
          disabled={stale && !open}
          onClick={(event) => {
            if (open) event.currentTarget.focus();
            setOpen(!open);
          }}
        >
          {t(open ? "Hide client routes" : "Show client routes")}
        </button>
        {open && <Routes />}
      </div>
    </div>
  );
}
