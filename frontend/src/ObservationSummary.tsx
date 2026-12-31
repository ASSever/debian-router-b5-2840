import { sections } from "./sections";
import { useState, useEffect } from "react";
import { Link } from "react-router";
import { useLocale } from "./locale";
import "./topology.css";

const observations = {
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
const readers = {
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
type Sample = {
  clients: unknown[];
  interfaces: {
    name: string;
    rx_bytes_per_second: number | null;
    tx_bytes_per_second: number | null;
  }[];
  system: { services: { unit: string; state: string }[] };
};
const sourceNames = [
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

type Props = {
  snapshot: Overview;
  lost: boolean;
  sample?: Sample;
  protocol?: string;
};

function AccessPoint({ device }: { device?: string }) {
  const { t } = useLocale();
  const [marked, setMarked] = useState(false);
  useEffect(() => {
    if (!marked) return;
    const clear = () => setMarked(false);
    const timeout = window.setTimeout(clear, 120000);
    document.addEventListener("visibilitychange", clear);
    return () => {
      window.clearTimeout(timeout);
      document.removeEventListener("visibilitychange", clear);
    };
  }, [marked]);
  return (
    <div className="topology-access" data-marked={marked}>
      <span>
        <Link to={sections.lan.path}>{t("External access point")}</Link>
        <span>
          {marked && device
            ? t("On {device} · operator report", { device })
            : t("Connection unconfirmed")}
        </span>
      </span>
      {device && (
        <button
          type="button"
          aria-pressed={marked}
          onClick={() => setMarked(!marked)}
        >
          {marked ? t("Clear marker") : t("Mark AP on {device}", { device })}
        </button>
      )}
    </div>
  );
}

function NodeIcon({
  kind,
}: {
  kind: "provider" | "port" | "router" | "clients";
}) {
  const paths = {
    provider:
      "M2 12a10 10 0 1 1 20 0a10 10 0 1 1-20 0M2 12h20M12 2c-6 6-6 14 0 20 6-6 6-14 0-20Z",
    port: "M3 5h18v13h-5v3H8v-3H3ZM7 5v5m3-5v5m4-5v5m3-5v5",
    router: "M3 8h18v10H3Zm3 5h1m3 0h1m4 0h3M6 4v4m12-4v4",
    clients: "M2 4h13v12H2Zm6 12v4m-4 0h8M18 9h4v11h-4z",
  };
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      width="21"
      height="21"
      aria-hidden="true"
    >
      <path d={paths[kind]} />
    </svg>
  );
}

export default function ObservationSummary({
  snapshot,
  lost,
  sample,
  protocol,
}: Props) {
  const { t, number, measure, language } = useLocale();
  const { ports, sources } = snapshot;
  function current(id: string) {
    const item = sources[id];
    if (!item || !Object.hasOwn(observations, item.state)) return "unavailable";
    if (lost || (item.at && !item.fresh)) return "stale";
    return item.state;
  }
  const status = (id: string) => t(observations[current(id)]);
  const services = current("services");
  const units =
    services === "ok" || services === "partial"
      ? sample?.system.services
      : undefined;
  const proxy = units?.find((u) => u.unit === "debian-router-sing-box.service");
  const required = [
    "debian-router-agent.service",
    "debian-router-api.service",
    "systemd-networkd.service",
    "debian-router-monitor.service",
    "debian-router-metrics.service",
  ];
  const stopped =
    units?.find((u) => u.state === "failed") ??
    units?.find((u) => u.state === "inactive" && required.includes(u.unit));
  const inactive = units?.filter((u) => u.state === "inactive") ?? [];
  const proxyState =
    proxy?.state === "active"
      ? t("Service active")
      : proxy?.state === "failed"
        ? t("Service failed")
        : proxy?.state === "inactive"
          ? t("Service inactive")
          : t("Unknown");
  const connected =
    current("lan_link") === "up" && ports.lan?.carrier === true
      ? ports.lan.device
      : undefined;
  const clientCount =
    current("clients") === "ok" && sample ? number(sample.clients.length) : "—";
  function notice() {
    for (const name of ["wan", "lan"] as const) {
      const port = ports[name];
      if (port && current(name + "_link") === "down")
        return {
          title: t("No link on {port}", {
            port: name.toUpperCase() + " · " + port.device,
          }),
          action: t("Check cable and port"),
          to: name === "wan" ? sections.internet.path : sections.lan.path,
        };
    }
    if (current("dns") === "failed")
      return {
        title: t("WAN name resolution failed"),
        action: t("Review DNS checks"),
        to: sections.monitoring.path,
      };
    if (current("internet") === "failed")
      return {
        title: t("WAN target unreachable"),
        action: t("Check connection history"),
        to: sections.monitoring.path,
      };
    if (stopped)
      return {
        title: t("Service stopped · {unit}", { unit: stopped.unit }),
        action: t("Review services"),
        to: sections.services.path,
      };
    if (current("guard") === "blocked")
      return {
        title: t("Kill Switch is blocking selected traffic"),
        action: t("Review VPN protection"),
        to: sections.vpn.path,
      };
    if (current("reserve") === "no_exit")
      return {
        title: t("No confirmed group exit"),
        action: t("Review group routing"),
        to: sections.routing.path,
      };
    if (current("reserve") === "backup")
      return {
        title: t("Backup exit active"),
        action: t("Review group routing"),
        to: sections.routing.path,
        info: true,
      };
    if (current("metrics") === "unavailable")
      return {
        title: t("Metrics collector unavailable"),
        action: t("Review services"),
        to: sections.services.path,
      };
    return undefined;
  }
  const issue = notice();
  function port(name: "wan" | "lan") {
    const key = name + "_link",
      link = ports[name],
      up = current(key) === "up" && link?.carrier === true;
    const rate =
      up && current("metrics") === "ok"
        ? sample?.interfaces.find((r) => r.name === link.device)
        : undefined;
    const speed = link?.speed_mbps;
    const traffic = (v: number | null | undefined) =>
      v == null ? "—" : measure(v, "B/s");
    return (
      <div
        className="topology-node"
        data-observation={key}
        data-state={current(key)}
      >
        <Link to={name === "wan" ? sections.internet.path : sections.lan.path}>
          <NodeIcon kind="port" />
          {t(name === "wan" ? "WAN port" : "LAN port")}
        </Link>
        <strong>
          <bdi>{link?.device ?? "—"}</bdi>
        </strong>
        <span>{status(key)}</span>
        {up && (
          <small>
            {speed != null && speed > 0
              ? t("Link · {speed}", { speed: measure(speed, "Mbps") })
              : t("Speed unknown")}
          </small>
        )}
        {rate && (
          <small className="topology-rate">
            <span>RX {traffic(rate.rx_bytes_per_second)}</span>{" "}
            <span>TX {traffic(rate.tx_bytes_per_second)}</span>
          </small>
        )}
      </div>
    );
  }
  return (
    <section
      className="overview-observations"
      aria-labelledby="observations-title"
    >
      <h3 id="observations-title" className="topology-title">
        {t("Network observations")}
      </h3>
      {issue && (
        <div role="status" className="topology-notice" data-info={!!issue.info}>
          <strong>{issue.title}</strong>
          <Link to={issue.to}>
            {issue.action}
            <span aria-hidden="true"> →</span>
          </Link>
        </div>
      )}
      <div className="topology-path">
        <div
          className="topology-node"
          data-observation="internet"
          data-state={current("internet")}
        >
          <Link to={sections.monitoring.path}>
            <NodeIcon kind="provider" />
            {t("Provider")}
          </Link>
          <strong>{t("Internet")}</strong>
          <span>
            {current("internet") === "ok"
              ? t("WAN target reachable")
              : status("internet")}
          </span>
          <small>
            {current("wan") === "ok" && protocol
              ? protocol
              : t("WAN profile unavailable")}
          </small>
        </div>
        {port("wan")}
        <div className="topology-node topology-hub" data-observation="services">
          <Link to={sections.services.path}>
            <NodeIcon kind="router" />
            B5
          </Link>
          <strong>
            {units?.length
              ? t("{up} of {total} active", {
                  up: number(units.filter((u) => u.state === "active").length),
                  total: number(units.length),
                })
              : status("services")}
          </strong>
          <span>{t("Sampled services")}</span>
          <small>
            {t("Management port")} ·{" "}
            <bdi>{ports.management?.device ?? "—"}</bdi> ·{" "}
            {status("management_link")}
          </small>
        </div>
        {port("lan")}
      </div>
      <div className="topology-signals">
        {(
          [
            ["dns", "WAN DNS check", sections.monitoring.path, status("dns")],
            ["vpn", "VPN", sections.vpn.path, status("vpn")],
            ["proxy", "Proxy", sections.proxy.path, proxyState],
            ["guard", "Kill Switch", sections.vpn.path, status("guard")],
            [
              "reserve",
              "Group reserve",
              sections.routing.path,
              status("reserve"),
            ],
          ] as const
        ).map(([id, label, to, value]) => (
          <div
            key={id}
            data-observation={id}
            data-state={id === "proxy" ? proxy?.state : current(id)}
          >
            <Link to={to}>{t(label)}</Link>
            <span>{value}</span>
          </div>
        ))}
      </div>
      <div className="topology-lan">
        <AccessPoint key={connected ?? ""} device={connected} />
        <div data-observation="clients">
          <Link to={sections.devices.path}>
            <NodeIcon kind="clients" />
            {t("Clients")}
          </Link>
          <span>
            {t("LAN IPs with counters")} · <bdi>{clientCount}</bdi>
          </span>
        </div>
      </div>
      <p className="topology-hint">
        {t(
          "AP markers last up to two minutes on this page. B5 cannot tell which clients use the AP or Wi-Fi.",
        )}
      </p>
      {inactive.length > 0 && (
        <details className="topology-services">
          <summary>
            {t("Inactive services · {count}", {
              count: number(inactive.length),
            })}
          </summary>
          <p>{t("Optional services may be off by design.")}</p>
          <ul>
            {inactive.map((u) => (
              <li key={u.unit}>
                <Link to={sections.services.path}>{u.unit}</Link>
              </li>
            ))}
          </ul>
        </details>
      )}
      <details>
        <summary>{t("Sources and freshness")}</summary>
        <p>
          {t(
            "DNS and WAN show the most recent configured WAN probe for each check. They do not measure every site or the client’s DNS path.",
          )}
        </p>
        <p>
          {t(
            "RX and TX are sampled bytes per second. Link speed is negotiated capacity. Proxy reports the service state. Reserve applies only to the monitored group.",
          )}
        </p>
        <ul>
          {sourceNames.map(([id, title]) => {
            const item = sources[id],
              date = item?.at ? new Date(item.at) : null;
            return (
              <li key={id}>
                <strong>{t(title)}</strong>
                {" · "}
                {status(id)}
                {item &&
                  Object.hasOwn(readers, item.source) &&
                  " · " + t(readers[item.source])}
                {date && Number.isFinite(date.getTime()) && (
                  <>
                    {" · "}
                    <time dateTime={item.at}>
                      {date.toLocaleString(language)}
                    </time>
                  </>
                )}
                {item?.ttl_seconds > 0 &&
                  " · " +
                    t("Valid for {seconds} s", {
                      seconds: number(item.ttl_seconds),
                    })}
              </li>
            );
          })}
        </ul>
      </details>
      {snapshot.limited && (
        <p role="status">
          {t(
            "Only the most recent part of the traffic chart fits in this overview.",
          )}
        </p>
      )}
    </section>
  );
}
