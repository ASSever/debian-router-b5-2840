import { InspectorHost } from "./inspectorHost";
import SystemMonitor from "./SystemMonitor";
import RatePlot from "./RatePlot";
import { sections } from "./sections";
import { visibleInterval } from "./visibleInterval";
import ServicePanel from "./ServicePanel";
import MonitorPanel from "./MonitorPanel";
import ChartTable from "./ChartTable";
import { useLocale } from "./locale";
import { useEffect, useState, useContext } from "react";
import { Link as PageLink } from "react-router";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import {
  internetStates,
  wanStatusStaleMs,
  type InternetCheck,
} from "./wanStatus";
import {
  isWanProfile,
  wanProtocols,
  wanStates,
  type WanProfile,
} from "./wanProfile";

import ObservationSummary from "./ObservationSummary";
import type { Overview } from "./observations";
import TrafficHistory from "./TrafficHistory";
import "./dashboard.css";

type Rate = {
  name: string;
  rx_bytes_per_second: number | null;
  tx_bytes_per_second: number | null;
};

type Space = { used_bytes: number; total_bytes: number };
type Link = {
  duplex?: string;
  rx_errors?: number | null;
  tx_errors?: number | null;
  rx_dropped?: number | null;
  tx_dropped?: number | null;
  carrier_seconds?: number | null;
  name: string;
  operational_state: string;
  carrier?: boolean | null;
  speed_mbps: number | null;
  addresses: string[];
};

export type Point = {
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
type RatePoint = Pick<Point, "sampled_at" | "interfaces" | "clients">;
type History = {
  stale: boolean;
  points: Point[];
  version?: string;
  chart?: RatePoint[];
  wan?: WanProfile;
} & Partial<Overview>;
type View = "overview" | "monitoring" | "services";
type Readiness = "online" | "offline" | "checking";
const refreshInterval = 30_000;

export default function Dashboard({
  authorized,
  sessionKey,
  view = "overview",
  health = "checking",
  checkedAt,
  internetCheck,
}: {
  authorized: boolean;
  sessionKey: number;
  view?: View;
  health?: Readiness;
  checkedAt?: Date;
  internetCheck?: InternetCheck;
}) {
  const { t } = useLocale();
  return (
    <section
      className="dashboard status-card"
      aria-labelledby="dashboard-title"
    >
      <div className="dashboard-heading">
        <h2 id="dashboard-title">{t("Dashboard")}</h2>
      </div>
      <div className="dashboard-body">
        {authorized ? (
          <DashboardContent
            key={sessionKey + "-" + view}
            view={view}
            health={health}
            checkedAt={checkedAt}
            internetCheck={internetCheck}
          />
        ) : (
          <p>{t("Sign in as administrator to view the dashboard.")}</p>
        )}
      </div>
    </section>
  );
}

async function readStatus<T>(
  api: ApiRequest,
  path: string,
  signal: AbortSignal,
): Promise<T | null> {
  try {
    const response = await api(path, { signal, timeoutMs: 8_000 });
    return response.ok ? ((await response.json()) as T) : null;
  } catch {
    return null;
  }
}

function DashboardContent({
  view,
  health,
  checkedAt,
  internetCheck,
}: {
  view: View;
  health: Readiness;
  checkedAt?: Date;
  internetCheck?: InternetCheck;
}) {
  const { t } = useLocale();
  const api = useApi();
  const overview = view === "overview";
  const [history, setHistory] = useState<History | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const wanStatus =
    !unavailable &&
    history?.sources?.wan?.state !== "stale" &&
    isWanProfile(history?.wan)
      ? history.wan
      : null;
  useEffect(() => {
    const scope = new AbortController();
    let pending = false;
    let expiry: number | undefined;
    let received: number | undefined;
    let snapshot: History | null = null;
    // Local expiry changes labels only. The server time in the response
    // anchors age, and a suspended tab catches up when it becomes visible.
    const expire = () => {
      window.clearTimeout(expiry);
      if (
        document.hidden ||
        !snapshot?.at ||
        !snapshot.sources ||
        received === undefined
      )
        return;
      const elapsed = performance.now() - received;
      const now = Date.parse(snapshot.at) + elapsed;
      const sources = { ...snapshot.sources };
      let wait = Infinity;
      let changed = false;
      for (const [key, item] of Object.entries(sources)) {
        if (!item.at || !item.fresh) continue;
        const remaining = Date.parse(item.at) + item.ttl_seconds * 1000 - now;
        if (remaining > 0) {
          wait = Math.min(wait, remaining);
          continue;
        }
        sources[key] = { ...item, fresh: false, state: "stale" };
        changed = true;
      }
      if (changed) {
        snapshot = {
          ...snapshot,
          sources,
          stale: snapshot.stale || sources.metrics?.state === "stale",
        };
        setHistory(snapshot);
      }
      if (Number.isFinite(wait))
        expiry = window.setTimeout(expire, Math.ceil(wait));
    };
    document.addEventListener("visibilitychange", expire);
    const refresh = async () => {
      if (pending) return;
      pending = true;
      const { signal } = scope;
      const data = await readStatus<History>(
        api,
        overview ? "/api/dashboard/overview" : "/api/dashboard",
        signal,
      );
      if (!signal.aborted) {
        const valid = data !== null && Array.isArray(data.points);
        if (valid) {
          snapshot = data;
          received = performance.now();
          setHistory(data);
          expire();
        }
        setUnavailable(!valid);
      }
      pending = false;
    };
    if (!document.hidden) void refresh();
    const stop = visibleInterval(() => {
      if (!document.hidden) void refresh();
    }, refreshInterval);
    return () => {
      scope.abort();
      document.removeEventListener("visibilitychange", expire);
      window.clearTimeout(expiry);
      stop();
    };
  }, [api, overview]);

  const stale = Boolean(unavailable || history?.stale);
  const host = useContext(InspectorHost);
  const snapshot =
    overview && history?.sources && history.ports && history.at
      ? {
          sources: history.sources,
          ports: history.ports,
          at: history.at,
          limited: history.limited === true,
        }
      : null;
  const workstation = snapshot && host !== undefined;
  const monitoring = view === "monitoring" && host !== undefined;
  const latest = history?.points.at(-1);
  return (
    <>
      {snapshot && history && (
        <ObservationSummary
          snapshot={snapshot}
          lost={unavailable}
          sample={latest}
          protocol={wanStatus ? t(wanProtocols[wanStatus.protocol]) : undefined}
        >
          {workstation ? (
            <SystemMonitor
              snapshot={snapshot}
              host={host}
              sample={latest}
              version={history.version}
              lost={unavailable}
              stale={stale}
            >
              {latest && (
                <TrafficChart
                  title={t("Interface traffic")}
                  points={
                    history.chart ? [...history.chart, latest] : history.points
                  }
                  kind="interfaces"
                  labels={["RX", "TX"]}
                  preferred={
                    snapshot.ports.wan?.device ?? latest.system.wan?.name
                  }
                  lines
                />
              )}
            </SystemMonitor>
          ) : undefined}
        </ObservationSummary>
      )}
      {overview && (
        <RouterAvailability
          health={health}
          checkedAt={checkedAt}
          sample={history?.points.at(-1)}
          wanStatus={wanStatus}
          port={
            overview && !unavailable && history?.sources?.wan_link?.fresh
              ? history?.ports?.wan
              : undefined
          }
          version={history?.version}
          stale={stale}
          internetCheck={internetCheck}
        />
      )}
      {view === "monitoring" && (
        <div className={monitoring ? "monitor-station" : undefined}>
          {monitoring && (
            <>
              <nav className="monitor-jumps" aria-label={t("Monitoring")}>
                {[
                  ["traffic-heading", "LAN history"],
                  ["probe-targets", "Connectivity checks"],
                  ["probe-events", "Outages and path changes"],
                  ["monitor-resources", "Resources and rates"],
                ].map(([id, title]) => (
                  <button
                    type="button"
                    key={id}
                    disabled={
                      !latest &&
                      (id === "traffic-heading" || id === "monitor-resources")
                    }
                    onClick={() => {
                      const section = document.getElementById(id);
                      section?.focus({ preventScroll: true });
                      section?.scrollIntoView({ block: "start" });
                    }}
                  >
                    {t(title)}
                  </button>
                ))}
              </nav>
              {latest && (
                <TrafficHistory
                  at={latest.sampled_at}
                  stale={stale}
                  workspace
                />
              )}
            </>
          )}
          <MonitorPanel />
          {monitoring && latest && (
            <h3 id="monitor-resources" tabIndex={-1}>
              {t("Resources and rates")}
            </h3>
          )}
        </div>
      )}
      {view === "services" && <ServicePanel workstation={host !== undefined} />}
      {unavailable && (
        <p role="alert">{t("Dashboard data is unavailable. Retrying…")}</p>
      )}
      {!history && !unavailable && (
        <p role="status">{t("Loading measurements…")}</p>
      )}
      {history && (
        <Measurements
          history={history}
          stale={stale}
          view={view}
          movedChart={!!workstation}
          movedHistory={monitoring}
        />
      )}
    </>
  );
}

const apiStates: Record<Readiness, string> = {
  online: "API online",
  offline: "Connection lost",
  checking: "Checking connection",
};
function RouterAvailability({
  health,
  checkedAt,
  sample,
  wanStatus,
  port,
  version,
  stale,
  internetCheck,
}: {
  health: Readiness;
  checkedAt?: Date;
  sample?: Point;
  wanStatus: WanProfile | null;
  port?: Overview["ports"]["wan"];
  version?: string;
  stale: boolean;
  internetCheck?: InternetCheck;
}) {
  const { t, language, measure } = useLocale();
  const system = sample?.system;
  const carrier = port
    ? port.carrier
    : wanStatus
      ? wanStatus.physical_carrier
      : system?.wan?.carrier;
  const speed = port ? port.speed_mbps : system?.wan?.speed_mbps;
  const ipAddresses = (family: "ipv4" | "ipv6") => {
    const addresses = wanStatus
      ? wanStatus[family].addresses
      : system?.wan?.addresses.filter(
          (address) => address.includes(":") === (family === "ipv6"),
        );
    return addresses?.join(", ") || t(addresses ? "None" : "Unavailable");
  };
  const lastCheck =
    internetCheck &&
    checkedAt !== undefined &&
    checkedAt.getTime() - internetCheck.checkedAt.getTime() > wanStatusStaleMs;
  const sampleState = (text: string) =>
    stale && sample ? t("{value} · stale sample", { value: text }) : text;
  const currentWAN = (text: string) => (wanStatus ? text : sampleState(text));
  const sampleStateForCheck = (text: string) =>
    lastCheck ? t("{value} · stale sample", { value: text }) : text;

  return (
    <section aria-labelledby="availability-heading">
      <h3 id="availability-heading">{t("Router availability")}</h3>
      <dl className="dashboard-resources">
        <div data-state={health}>
          <dt>{t("API readiness")}</dt>
          <dd>{t(apiStates[health])}</dd>
        </div>
        <div>
          <dt>{t("WAN carrier")}</dt>
          <dd>
            {currentWAN(
              t(
                carrier === true
                  ? "Link detected"
                  : carrier === false
                    ? "No link"
                    : "Link unknown",
              ),
            )}
            {speed != null &&
              speed > 0 &&
              carrier === true &&
              " · " + measure(speed, "Mbps")}
          </dd>
        </div>
        <div>
          <dt>WAN IPv4</dt>
          <dd>{currentWAN(ipAddresses("ipv4"))}</dd>
        </div>
        <div>
          <dt>WAN IPv6</dt>
          <dd>{currentWAN(ipAddresses("ipv6"))}</dd>
        </div>
        <div>
          <dt>{t("Observed public IPv4")}</dt>
          <dd>
            {!lastCheck && internetCheck?.publicIPv4 && carrier !== false
              ? internetCheck.publicIPv4
              : t("Not checked")}
          </dd>
        </div>
        <div>
          <dt>{t("WAN mode")}</dt>
          <dd>
            {wanStatus
              ? t(wanProtocols[wanStatus.protocol]) +
                " · " +
                t(wanStates[wanStatus.state])
              : t("Unavailable")}
          </dd>
        </div>
        <div>
          <dt>{t("Internet check")}</dt>
          <dd>
            {carrier === false && (wanStatus || port) ? (
              t(internetStates.down)
            ) : internetCheck ? (
              <>
                {sampleStateForCheck(t(internetStates[internetCheck.status]))}
                {" · "}
                <time dateTime={internetCheck.checkedAt.toISOString()}>
                  {internetCheck.checkedAt.toLocaleTimeString(language)}
                </time>
              </>
            ) : (
              t("Not checked")
            )}
            <br />
            <PageLink to={sections.diagnostics.path}>
              {t("WAN diagnostics")}
            </PageLink>
          </dd>
        </div>
        <div>
          <dt>{t("Router firewall")}</dt>
          <dd>
            {sampleState(
              t(
                system?.firewall_enabled == null
                  ? "Unavailable"
                  : system.firewall_enabled
                    ? "Enabled"
                    : "Disabled",
              ),
            )}
          </dd>
        </div>
        <div>
          <dt>{t("HTTPS management")}</dt>
          <dd>
            {t(
              health === "online"
                ? "Current session reachable"
                : health === "offline"
                  ? "Connection lost"
                  : "Checking connection",
            )}
          </dd>
        </div>
        {version && (
          <div>
            <dt>{t("Installed version")}</dt>
            <dd>{version}</dd>
          </div>
        )}
      </dl>
    </section>
  );
}

function Measurements({
  history,
  movedChart,
  movedHistory,
  stale,
  view,
}: {
  history: History;
  movedChart: boolean;
  movedHistory: boolean;
  stale: boolean;
  view: View;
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
    return (
      <p role="status">
        {t(
          history.sources?.metrics?.state === "unavailable"
            ? "Measurements unavailable. Other observations are shown separately."
            : "Waiting for the first saved measurement.",
        )}
      </p>
    );
  const series = history.chart ? [...history.chart, latest] : history.points;
  const system = latest.system;
  return (
    <>
      <p className="dashboard-timestamp">
        {stale ? t("Stale measurement") : t("Last measurement")}{" "}
        <time dateTime={latest.sampled_at}>
          {new Date(latest.sampled_at).toLocaleString(language)}
        </time>
      </p>
      {view === "services" ? (
        <>
          <h3>{t("Last sampled service status")}</h3>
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
            {view !== "overview" && (
              <div>
                <dt>{t("WAN link")}</dt>
                <dd>{formatLink(system.wan)}</dd>
              </div>
            )}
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
            {view !== "overview" && (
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
            )}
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
              <dt>{t("Observed WAN link uptime")}</dt>
              <dd>
                {system.wan?.carrier_seconds == null
                  ? t("Unavailable")
                  : t("At least {seconds} s", {
                      seconds: number(system.wan.carrier_seconds),
                    })}
              </dd>
            </div>
            {(
              [
                ["WAN", system.wan],
                ["LAN", system.lan],
              ] as const
            ).map(([name, link]) => (
              <div key={name}>
                <dt>
                  {name} · {t("Duplex")}
                </dt>
                <dd>
                  {link?.duplex
                    ? t(link.duplex === "full" ? "Full duplex" : "Half duplex")
                    : t("Unavailable")}
                </dd>
                <dt>{t("Errors RX / TX")}</dt>
                <dd>
                  {link?.rx_errors == null ? "—" : number(link.rx_errors)} /{" "}
                  {link?.tx_errors == null ? "—" : number(link.tx_errors)}
                </dd>
                <dt>{t("Drops RX / TX")}</dt>
                <dd>
                  {link?.rx_dropped == null ? "—" : number(link.rx_dropped)} /{" "}
                  {link?.tx_dropped == null ? "—" : number(link.tx_dropped)}
                </dd>
              </div>
            ))}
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
          {!movedHistory && (
            <TrafficHistory at={latest.sampled_at} stale={stale} />
          )}
          {!latest.traffic_available && (
            <p role="status">
              {t("Current traffic counters are unavailable.")}
            </p>
          )}
          {!movedChart && (
            <TrafficChart
              title={t("Interface traffic")}
              points={series}
              kind="interfaces"
              labels={["RX", "TX"]}
              preferred={view === "overview" ? system.wan?.name : undefined}
            />
          )}
          <TrafficChart
            title={t("LAN client traffic")}
            points={series}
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
  preferred,
  lines = false,
}: {
  title: string;
  points: RatePoint[];
  kind: "interfaces" | "clients";
  labels: [string, string];
  preferred?: string;
  lines?: boolean;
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
    : preferred && names.includes(preferred)
      ? preferred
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
    <figure className="dashboard-chart" data-lines={lines || undefined}>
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
            {lines ? (
              <RatePlot samples={data} max={max} />
            ) : (
              data.map(({ time, rx, tx }, index) => (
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
                          data-rate={value === 0 ? "zero" : undefined}
                          style={{
                            height:
                              value === 0
                                ? "2px"
                                : `${Math.max(2, (value / max) * 100)}%`,
                          }}
                        />
                      ),
                  )}
                </div>
              ))
            )}
          </div>
          <ChartTable
            title={title}
            columns={labels}
            rows={() =>
              data.map((item) => [
                new Date(item.time).toLocaleString(language),
                measure(item.rx, "B/s"),
                measure(item.tx, "B/s"),
              ])
            }
          />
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
