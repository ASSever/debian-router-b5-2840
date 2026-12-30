import { Link } from "react-router";
import { useLocale } from "./locale";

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
};
const readers = {
  sysfs: "Kernel link",
  roles: "Installed roles",
  metrics: "Metrics collector",
  profile: "WAN profile",
  monitor: "Connectivity monitor",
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

const indicators = [
  ["wan_link", "WAN port", "/internet"],
  ["lan_link", "LAN port", "/lan"],
  ["management_link", "Management port", "/internet"],
  ["dns", "WAN DNS check", "/monitoring"],
  ["internet", "WAN target", "/monitoring"],
  ["services", "Sampled services", "/services"],
] as const;
const sourceNames = [
  ...indicators,
  ["roles", "Port assignments"],
  ["wan", "WAN profile"],
  ["metrics", "System resources"],
  ["clients", "LAN IPs with counters"],
] as const;
type Props = {
  snapshot: Overview;
  lost: boolean;
  units?: { unit: string; state: string }[];
};

export default function ObservationSummary({ snapshot, lost, units }: Props) {
  const { t, language, measure, number } = useLocale();
  const { ports, sources } = snapshot;
  function state(id: string) {
    const value = sources[id];
    if (!value || !Object.hasOwn(observations, value.state))
      return t("Unavailable");
    if (lost || (value.at && !value.fresh)) return t("Stale measurement");
    return t(observations[value.state]);
  }
  return (
    <section
      className="overview-observations"
      aria-labelledby="observations-title"
    >
      <h3 id="observations-title">{t("Network observations")}</h3>
      <dl className="dashboard-resources">
        {indicators.map(([id, title, link]) => {
          const port =
            id === "wan_link"
              ? ports.wan
              : id === "lan_link"
                ? ports.lan
                : id === "management_link"
                  ? ports.management
                  : undefined;
          const speed = port?.speed_mbps;
          const counted = units?.filter((u) => u.state !== "unavailable");
          return (
            <div key={id} data-observation={id}>
              <dt>
                <Link to={link}>{t(title)}</Link>
              </dt>
              <dd>
                {port && (
                  <>
                    <bdi>{port.device}</bdi>
                    {" · "}
                  </>
                )}
                {state(id)}
                {port?.carrier === true && (
                  <>
                    <br />
                    {typeof speed === "number" && speed > 0
                      ? measure(speed, "Mbps")
                      : t("Speed unknown")}
                  </>
                )}
                {id === "services" && counted?.length ? (
                  <>
                    <br />
                    {t("{up} of {total} active", {
                      up: number(
                        counted.filter((u) => u.state === "active").length,
                      ),
                      total: number(counted.length),
                    })}
                  </>
                ) : null}
              </dd>
            </div>
          );
        })}
      </dl>
      <details>
        <summary>{t("Sources and freshness")}</summary>
        <p>
          {t(
            "DNS and WAN show the most recent configured WAN probe for each check. They do not measure every site or the client’s DNS path.",
          )}
        </p>
        <ul>
          {sourceNames.map(([id, title]) => {
            const item = sources[id];
            const date = item?.at ? new Date(item.at) : null;
            return (
              <li key={id}>
                <strong>{t(title)}</strong>
                {" · "}
                {state(id)}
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
