import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router";
import type { Point } from "./Dashboard";
import { useLocale } from "./locale";
import {
  observations,
  observationState,
  readers,
  sourceNames,
  type Overview,
  type SourceId,
} from "./observations";
import { sections } from "./sections";
import { usePanelDialog } from "./usePanelDialog";
import { ReviewOperation } from "./Workbench";
import "./systemMonitor.css";

type Props = {
  snapshot: Overview;
  sample?: Point;
  stale: boolean;
  lost: boolean;
  version?: string;
  host: HTMLDivElement | null;
  children: ReactNode;
};

const roles = ["wan", "lan", "management"] as const;
function linkSource(role: (typeof roles)[number]) {
  return `${role}_link` as const;
}

export default function SystemMonitor({
  snapshot,
  sample,
  stale,
  lost,
  version,
  host,
  children,
}: Props) {
  const { t, number, measure, language } = useLocale();
  const { ports, sources } = snapshot;
  const state = (key: SourceId) => observationState(snapshot, lost, key);
  const status = (key: SourceId) => t(observations[state(key)]);
  const { active, open, dismiss, dialog } = usePanelDialog(!host);
  const [{ id: selected, key: control }, select] = useState<{
    id: SourceId;
    key: string;
  }>({ id: "metrics", key: "cpu" });
  const trigger = useRef<HTMLButtonElement | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const wasOpen = useRef(false);
  useLayoutEffect(() => {
    if (active) heading.current?.focus();
    else if (wasOpen.current && !document.querySelector("dialog[open]"))
      trigger.current?.focus();
    wasOpen.current = active;
  }, [active, selected, host]);
  function action(id: SourceId, key: string = id) {
    return {
      "aria-haspopup": host ? undefined : ("dialog" as const),
      "aria-expanded": active && key === control,
      onClick: (e: React.MouseEvent<HTMLButtonElement>) => {
        trigger.current = e.currentTarget;
        select({ id, key });
        if (!active) open(trigger.current);
        else heading.current?.focus();
      },
    };
  }
  const unavailable = t("Unavailable");
  const fresh = !stale && state("metrics") === "ok";
  const metrics = sample?.system;
  const memory = metrics?.memory;
  const cpu = metrics?.cpu_percent;
  const ram =
    memory && memory.total_bytes > 0
      ? (memory.used_bytes * 100) / memory.total_bytes
      : null;
  const up = (role: (typeof roles)[number]) =>
    state(linkSource(role)) === "up" && ports[role]?.carrier === true;
  const rate = (role: (typeof roles)[number]) =>
    fresh && up(role)
      ? sample?.interfaces.find((i) => i.name === ports[role]?.device)
      : undefined;
  const traffic = (v: number | null | undefined) =>
    v == null ? "—" : measure(v, "B/s");
  const rx = rate("wan")?.rx_bytes_per_second;
  const speed = ports.wan?.speed_mbps;
  const load =
    rx != null && speed && speed > 0
      ? (100 * (rx * 8)) / (speed * 1_000_000)
      : null;
  const units = metrics?.services;
  const serviceSummary =
    units?.length && state("services") === "ok"
      ? t("{up} of {total} active", {
          up: number(units.filter((u) => u.state === "active").length),
          total: number(units.length),
        })
      : status("services");
  const count =
    state("clients") === "ok" && sample?.traffic_available
      ? sample.clients.length
      : null;
  const stamp = (at?: string) =>
    at && Number.isFinite(Date.parse(at)) ? (
      <time dateTime={at}>{new Date(at).toLocaleTimeString(language)}</time>
    ) : (
      "—"
    );
  const cards = [
    {
      id: "wan_link",
      key: "wan",
      title: "WAN ↓",
      value: traffic(rx),
      note: up("wan")
        ? "TX " + traffic(rate("wan")?.tx_bytes_per_second)
        : status("wan_link"),
      level: load,
    },
    {
      id: "metrics",
      key: "cpu",
      title: t("CPU"),
      value: cpu == null ? "—" : measure(cpu, "%"),
      note:
        metrics?.temperature_c == null
          ? t("CPU temperature") + " · —"
          : measure(metrics.temperature_c, "°C"),
      level: cpu,
    },
    {
      id: "metrics",
      key: "ram",
      title: "RAM",
      value: ram === null ? "—" : measure(ram, "%"),
      note: memory
        ? number(memory.used_bytes / 2 ** 30) +
          " / " +
          measure(memory.total_bytes / 2 ** 30, "GiB")
        : unavailable,
      level: ram,
    },
    {
      id: "clients",
      key: "clients",
      title: "LAN · IP",
      value: count == null ? "—" : number(count),
      note: count == null ? status("clients") : t("IPs with counters"),
    },
  ] as const;
  const sourceLine = (id: SourceId) => {
    const item = sources[id];
    return (
      <div key={id} data-state={state(id)}>
        <dt>{t(sourceNames.find(([key]) => key === id)?.[1] ?? id)}</dt>
        <dd>
          {status(id)}
          <br />
          {stamp(item?.at)}
        </dd>
      </div>
    );
  };
  const card = cards.find((c) => c.key === control);
  const selectedRole = roles.find((role) => linkSource(role) === selected);
  const port = selectedRole && ports[selectedRole];
  const source = sources[selected];
  const inspector = (
    <div
      className="source-inspector"
      onKeyDown={(e) => {
        if (host && active && e.key === "Escape") dismiss();
      }}
    >
      <div className="inspector-heading">
        {active && (
          <button type="button" className="refresh-button" onClick={dismiss}>
            {t(host ? "Close panel" : "Back")}
          </button>
        )}
        <span>
          {t("Inspector")} / {t("Overview")}
        </span>
        <h2 tabIndex={-1} ref={heading}>
          {active
            ? t(sourceNames.find(([id]) => id === selected)?.[1] ?? selected)
            : t("System monitor")}
        </h2>
      </div>
      {!host && <ReviewOperation dismiss={dismiss} />}
      <div className="inspector-part">
        <h3>{t(active ? "Source" : "System resources")}</h3>
        <dl>
          {active ? (
            <>
              <div>
                <dt>{t("Source")}</dt>
                <dd>
                  {source && Object.hasOwn(readers, source.source)
                    ? t(readers[source.source])
                    : unavailable}
                </dd>
              </div>
              {card && (
                <div>
                  <dt>{card.title}</dt>
                  <dd>
                    {card.value}
                    <br />
                    {card.note}
                  </dd>
                </div>
              )}
              {sourceLine(selected)}
              {source?.ttl_seconds > 0 && (
                <div>
                  <dt>TTL</dt>
                  <dd>
                    {t("Valid for {seconds} s", {
                      seconds: number(source.ttl_seconds),
                    })}
                  </dd>
                </div>
              )}
              {port && selectedRole && (
                <>
                  <div>
                    <dt>{t("Interface")}</dt>
                    <dd>{port.device}</dd>
                  </div>
                  <div>
                    <dt>RX / TX</dt>
                    <dd>
                      {traffic(rate(selectedRole)?.rx_bytes_per_second)}
                      <br />
                      {traffic(rate(selectedRole)?.tx_bytes_per_second)}
                    </dd>
                  </div>
                  {sourceLine("metrics")}
                </>
              )}
            </>
          ) : (
            <>
              {version && (
                <div>
                  <dt>{t("Installed version")}</dt>
                  <dd>{version}</dd>
                </div>
              )}
              <div>
                <dt>{t("System uptime")}</dt>
                <dd>
                  {metrics?.uptime_seconds == null
                    ? "—"
                    : measure(Math.floor(metrics.uptime_seconds / 60), "min")}
                </dd>
              </div>
              {sourceLine("metrics")}
              {sourceLine("services")}
            </>
          )}
        </dl>
        {active && selected === "clients" && (
          <p>
            {t(
              "An IP with traffic counters does not identify a unique device.",
            )}
          </p>
        )}
        {active && port && (
          <p>
            {t(
              "Link speed is negotiated capacity. RX and TX are sampled bytes per second.",
            )}
          </p>
        )}
      </div>
      <div className="inspector-part">
        <h3>{t("Network observations")}</h3>
        <dl>
          {sourceLine("dns")}
          {sourceLine("internet")}
          {sourceLine("guard")}
        </dl>
        <Link to={sections.monitoring.path}>{t("Review DNS checks")} ↗</Link>
      </div>
    </div>
  );
  return (
    <div className="system-monitor">
      <div className="monitor-tools">
        <div>
          <strong>{t("System monitor")}</strong> ·{" "}
          <span data-stale={!fresh}>
            {t(
              !sample
                ? "Awaiting observation"
                : fresh
                  ? "Last measurement"
                  : "Stale measurement",
            )}{" "}
            {stamp(sample?.sampled_at)}
          </span>
        </div>
        <Link to={sections.diagnostics.path}>{t("WAN diagnostics")} ↗</Link>
      </div>
      <div className="monitor-metrics" data-stale={!fresh}>
        {cards.map((c) => (
          <button
            type="button"
            key={c.key}
            data-metric={c.key}
            {...action(c.id, c.key)}
          >
            <span>{c.title}</span>
            <strong>{c.value}</strong>
            <small>{c.note}</small>
            {fresh && "level" in c && c.level != null && (
              <progress
                value={Math.min(100, Math.max(0, c.level))}
                max={100}
                aria-hidden="true"
              />
            )}
          </button>
        ))}
      </div>
      <div className="monitor-charts">
        {children ?? <div className="monitor-empty">{status("metrics")}</div>}
        <section className="monitor-route">
          <h3>{t("Network map")}</h3>
          <div>
            {(
              [
                [
                  "internet",
                  t("Provider"),
                  status("internet"),
                  sections.monitoring.path,
                ],
                [
                  "wan_link",
                  "WAN · " + (ports.wan?.device ?? "—"),
                  status("wan_link"),
                  sections.internet.path,
                ],
                ["services", "B5", serviceSummary, sections.services.path],
                [
                  "lan_link",
                  "LAN · " + (ports.lan?.device ?? "—"),
                  status("lan_link"),
                  sections.lan.path,
                ],
                [
                  "clients",
                  t("Clients"),
                  count == null
                    ? "—"
                    : t("IPs with counters") + " · " + number(count),
                  sections.devices.path,
                ],
              ] as const
            ).map(([id, title, detail, to]) => (
              <Link key={id} to={to} data-state={state(id)} data-node={id}>
                <strong>{title}</strong>
                <span>{detail ?? "—"}</span>
              </Link>
            ))}
          </div>
        </section>
      </div>
      <section className="monitor-ports">
        <h3>{t("Network ports")}</h3>
        <table className="ui-table" aria-label={t("Network ports")}>
          <thead>
            <tr>
              {[
                "Interface",
                "Port role",
                "Link state",
                "Link speed",
                "RX",
                "TX",
              ].map((k) => (
                <th key={k} scope="col">
                  {t(k)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {roles.map((role) => {
              const item = ports[role],
                key = linkSource(role),
                rates = rate(role);
              return (
                <tr
                  key={role}
                  data-state={state(key)}
                  data-selected={(active && key === control) || undefined}
                >
                  <td data-label={t("Interface")}>
                    <button type="button" {...action(key)}>
                      {item?.device ?? t("Unknown")}
                    </button>
                  </td>
                  <td data-label={t("Port role")}>
                    {role === "management"
                      ? t("Management")
                      : role.toUpperCase()}
                  </td>
                  <td data-label={t("Link state")}>
                    <span>{status(key)}</span>
                  </td>
                  <td data-label={t("Link speed")}>
                    {up(role) && item?.speed_mbps
                      ? measure(item.speed_mbps, "Mbps")
                      : "—"}
                  </td>
                  <td data-label="RX">{traffic(rates?.rx_bytes_per_second)}</td>
                  <td data-label="TX">{traffic(rates?.tx_bytes_per_second)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
      {host ? (
        createPortal(inspector, host)
      ) : (
        <dialog
          ref={dialog}
          className="ui-dialog inspector-layer"
          aria-label={t("Sources and freshness")}
          onCancel={(e) => {
            e.preventDefault();
            dismiss();
          }}
        >
          {active && inspector}
        </dialog>
      )}
    </div>
  );
}
