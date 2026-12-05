import { useLocale } from "./locale";
import { useEffect, useState } from "react";
import { useApi } from "./auth";

import "./dashboard.css";

type Rate = {
  name: string;
  rx_bytes_per_second: number | null;
  tx_bytes_per_second: number | null;
};

type Space = { used_bytes: number; total_bytes: number };
type Link = {
  name: string;
  operational_state: string;
  speed_mbps: number | null;
  addresses: string[];
};

type Point = {
  sampled_at: string;
  traffic_available: boolean;
  interfaces: Rate[];
  clients: Rate[];
  lan_prefixes: string[];
  system: {
    cpu_percent: number | null;
    temperature_c: number | null;
    memory: Space | null;
    disk: Space | null;
    uptime_seconds: number | null;
    wan: Link | null;
    lan: Link | null;
    wan_gateway: string | null;
    wan_dns: string[] | null;
    firewall_enabled: boolean | null;
    services: { unit: string; state: string }[];
  };
};
type History = { stale: boolean; points: Point[] };
export default function Dashboard({
  authorized,
  sessionKey,
  servicesOnly = false,
}: {
  authorized: boolean;
  sessionKey: number;
  servicesOnly?: boolean;
}) {
  const { t } = useLocale();
  const [open, setOpen] = useState(false);
  return (
    <section
      className="dashboard status-card"
      aria-labelledby="dashboard-title"
    >
      <div className="dashboard-heading">
        <h2 id="dashboard-title">{t("Dashboard")}</h2>
        <button
          className="refresh-button"
          type="button"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          {open ? t("Close dashboard") : t("Open dashboard")}
        </button>
      </div>
      {open && (
        <div className="dashboard-body">
          {authorized ? (
            <DashboardContent key={sessionKey} servicesOnly={servicesOnly} />
          ) : (
            <p>{t("Sign in as administrator to view the dashboard.")}</p>
          )}
        </div>
      )}
    </section>
  );
}

function DashboardContent({ servicesOnly }: { servicesOnly: boolean }) {
  const { t } = useLocale();
  const api = useApi();
  const [history, setHistory] = useState<History | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    let pending = false;
    const refresh = async () => {
      if (pending) return;
      pending = true;
      try {
        const response = await api("/api/dashboard", {
          timeoutMs: 8_000,
        });
        if (!response.ok) throw new Error("Dashboard unavailable");
        const data: History = await response.json();
        if (!active) return;
        setHistory(data);
        setError("");
      } catch {
        if (active) setError("Dashboard data is unavailable. Retrying…");
      } finally {
        pending = false;
      }
    };
    void refresh();
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, 30_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [api]);

  return (
    <>
      {error && <p role="alert">{t(error)}</p>}
      {!history && !error && <p role="status">{t("Loading measurements…")}</p>}
      {history && (
        <Measurements
          history={history}
          disconnected={Boolean(error)}
          servicesOnly={servicesOnly}
        />
      )}
    </>
  );
}

function Measurements({
  history,
  disconnected,
  servicesOnly,
}: {
  history: History;
  disconnected: boolean;
  servicesOnly: boolean;
}) {
  const { t, measure, language, number } = useLocale();
  const formatSpace = (space: Space | null) =>
    space
      ? `${measure(space.used_bytes / 2 ** 30, "GiB")} / ${measure(space.total_bytes / 2 ** 30, "GiB")}`
      : t("Unavailable");
  const formatLink = (link: Link | null) =>
    link
      ? [
          link.name,
          t(link.operational_state),
          ...link.addresses,
          link.speed_mbps === null ? null : measure(link.speed_mbps, "Mbps"),
        ]
          .filter(Boolean)
          .join(" · ")
      : t("Unavailable");
  const latest = history.points.at(-1);
  if (!latest)
    return <p role="status">{t("Waiting for the first saved measurement.")}</p>;
  const system = latest.system;
  return (
    <>
      <p className="dashboard-timestamp">
        {history.stale || disconnected
          ? t("Stale measurement")
          : t("Last measurement")}{" "}
        <time dateTime={latest.sampled_at}>
          {new Date(latest.sampled_at).toLocaleString(language)}
        </time>
      </p>
      {servicesOnly ? (
        <>
          <h3>{t("Services")}</h3>
          <ul className="dashboard-services">
            {system.services.map((service) => (
              <li key={service.unit}>
                <span>
                  {service.unit
                    .replace(/^debian-router-/, "")
                    .replace(/\.service$/, "")}
                </span>
                <strong data-state={service.state}>
                  {t(service.state.replaceAll("_", " "))}
                </strong>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <dl className="dashboard-resources">
            <div>
              <dt>{t("WAN link")}</dt>
              <dd>{formatLink(system.wan)}</dd>
            </div>
            <div>
              <dt>{t("LAN link")}</dt>
              <dd>{formatLink(system.lan)}</dd>
            </div>
            <div>
              <dt>{t("WAN gateway")}</dt>
              <dd>
                {system.wan_gateway === null
                  ? t("Unavailable")
                  : system.wan_gateway || t("None")}
              </dd>
            </div>
            <div>
              <dt>{t("WAN DNS")}</dt>
              <dd>
                {system.wan_dns === null
                  ? t("Unavailable")
                  : system.wan_dns.join(", ") || t("None")}
              </dd>
            </div>
            <div>
              <dt>{t("Router firewall")}</dt>
              <dd>
                {system.firewall_enabled === null
                  ? t("Unavailable")
                  : system.firewall_enabled
                    ? t("Enabled")
                    : t("Disabled")}
              </dd>
            </div>
            <div>
              <dt>{t("LAN IPs with counters")}</dt>
              <dd>
                {latest.traffic_available
                  ? number(latest.clients.length)
                  : t("Unavailable")}
              </dd>
            </div>
            <div>
              <dt>{t("CPU")}</dt>
              <dd>{measure(system.cpu_percent, "%")}</dd>
            </div>
            <div>
              <dt>{t("CPU temperature")}</dt>
              <dd>{measure(system.temperature_c, "°C")}</dd>
            </div>
            <div>
              <dt>{t("RAM used")}</dt>
              <dd>{formatSpace(system.memory)}</dd>
            </div>
            <div>
              <dt>{t("Storage used")}</dt>
              <dd>{formatSpace(system.disk)}</dd>
            </div>
            <div>
              <dt>{t("System uptime")}</dt>
              <dd>
                {measure(
                  system.uptime_seconds === null
                    ? null
                    : Math.floor(system.uptime_seconds / 60),
                  "min",
                )}
              </dd>
            </div>
          </dl>
          {!latest.traffic_available && (
            <p role="status">
              {t("Current traffic counters are unavailable.")}
            </p>
          )}
          <TrafficChart
            title={t("Interface traffic")}
            points={history.points}
            kind="interfaces"
            labels={["RX", "TX"]}
          />
          <TrafficChart
            title={t("LAN client traffic")}
            points={history.points}
            kind="clients"
            labels={[t("Download"), t("Upload")]}
          />
        </>
      )}
    </>
  );
}

function TrafficChart({
  title,
  points,
  kind,
  labels,
}: {
  title: string;
  points: Point[];
  kind: "interfaces" | "clients";
  labels: [string, string];
}) {
  const { t, measure, language } = useLocale();
  const [selected, setSelected] = useState("");
  const names = [
    ...new Set(
      points.flatMap((point) => point[kind].map((value) => value.name)),
    ),
  ].sort();
  const name = names.includes(selected)
    ? selected
    : (names.find((item) => item !== "lo") ?? names[0]);
  const data = points.map((point) => {
    const value = point[kind].find((row) => row.name === name);
    return {
      time: point.sampled_at,
      rx: value?.rx_bytes_per_second ?? null,
      tx: value?.tx_bytes_per_second ?? null,
    };
  });
  const max = Math.max(1, ...data.flatMap(({ rx, tx }) => [rx ?? 0, tx ?? 0]));
  const hasData = data.some(({ rx, tx }) => rx !== null || tx !== null);
  const first = Date.parse(data[0].time);
  const last = Date.parse(data[data.length - 1].time);
  const span = Math.max(last - first, 1);
  const tickWidth = Math.min(10, (30000 / span) * 80);
  const latest = data[data.length - 1];

  return (
    <figure className="dashboard-chart">
      <figcaption>
        <h3>{title}</h3>
        {name && (
          <select
            aria-label={title}
            value={name}
            onChange={(event) => setSelected(event.target.value)}
          >
            {names.map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
        )}
      </figcaption>
      {hasData ? (
        <>
          <p className="dashboard-legend">
            <span>
              {labels[0]} {measure(latest.rx, "B/s")}
            </span>
            <span>
              {labels[1]} {measure(latest.tx, "B/s")}
            </span>
          </p>
          <p className="dashboard-scale">
            {t("Scale 0–")}
            {measure(max, "B/s")}
          </p>
          <div
            className="dashboard-plot"
            aria-label={t("{title} saved samples", { title })}
            role="img"
          >
            {data.map(({ time, rx, tx }, index) => (
              <div
                key={`${time}-${index}`}
                className="dashboard-slot"
                style={{
                  left: `${((Date.parse(time) - first) / span) * (100 - tickWidth)}%`,
                  width: `${tickWidth}%`,
                }}
                title={`${new Date(time).toLocaleTimeString(language)} · ${labels[0]} ${measure(rx, "B/s")} · ${labels[1]} ${measure(tx, "B/s")}`}
              >
                {[rx, tx].map(
                  (value, direction) =>
                    value !== null && (
                      <span
                        key={direction}
                        className={`dashboard-bar dashboard-bar-${direction}`}
                        style={{
                          height: `${Math.max(2, (value / max) * 100)}%`,
                        }}
                      />
                    ),
                )}
              </div>
            ))}
          </div>
          <p className="dashboard-axis">
            <time>{new Date(first).toLocaleTimeString(language)}</time>
            <time>{new Date(last).toLocaleTimeString(language)}</time>
          </p>
        </>
      ) : (
        <p>{t("No rate measurements for this series yet.")}</p>
      )}
    </figure>
  );
}
