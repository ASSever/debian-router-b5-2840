import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useReservations, lookup } from "./dhcpReservations";
import type { Device } from "./DeviceRegistryPanel";
import { periods } from "./trafficPeriods";
import "./deviceTraffic.css";

export type Address = {
  ip: string;
  hostname?: string;
  leased: boolean;
  reserved: boolean;
  nud?: string;
  confidence: keyof typeof confidence;
  conflict_sources?: string[];
  reset?: boolean;
  traffic?: {
    from_ms: number;
    until_ms: number;
    upload: { bytes: number };
    download: { bytes: number };
  };
};
type Detail = {
  device: Device;
  observed_at: string | null;
  stale: boolean;
  truncated: boolean;
  unavailable: string[];
  history: null | {
    step: number;
    total: null | { download_bytes: number; upload_bytes: number };
    partial: boolean;
    reset: boolean;
    truncated: boolean;
    stale: boolean;
    from_ms?: number;
    until_ms?: number;
  };
};

const confidence = {
  observed: "ARP/NDP confirmed",
  indicated: "Unconfirmed binding",
  conflict: "Conflicting bindings",
};
const sources: Record<string, string> = {
  dhcp: "DHCP leases",
  neighbors: "LAN neighbors",
  reservations: "DHCP reservations",
  traffic: "Traffic",
};

export default function DeviceTraffic({
  device,
  observedAt,
  refresh,
  stale,
}: {
  device: Device;
  observedAt?: string | null;
  refresh: number;
  stale: boolean;
}) {
  const { t, language } = useLocale();
  const { list, stale: reservationsStale } = useReservations();
  const api = useApi();
  const [period, setPeriod] = useState(0);
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<{ key: string; data: Detail | null }>();
  const step = periods[period].step;
  const { device_id: id, zone, mac } = device;
  const key = [id, step, observedAt, refresh, retry].join("/");
  useEffect(() => {
    if (!id) return;
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      try {
        const query = new URLSearchParams({
          id: String(id),
          step: String(step),
        });
        const response = await api("/api/network/lan/device-detail?" + query, {
          signal,
          timeoutMs: 5000,
        });
        if (!response.ok) throw new Error();
        const data: Detail = await response.json();
        if (
          data.device.device_id !== id ||
          data.device.mac !== mac ||
          data.device.zone !== zone ||
          !Array.isArray(data.device.addresses) ||
          !Array.isArray(data.unavailable) ||
          (data.history !== null && data.history.step !== step)
        )
          throw new Error();
        if (!signal.aborted) setResult({ key, data });
      } catch {
        if (!signal.aborted) setResult({ key, data: null });
      }
    }
    void load();
    return () => controller.abort();
  }, [api, key, id, step, zone, mac]);

  const detail = result?.key === key ? result.data : undefined;
  const history = detail?.history;
  const addresses = detail?.device.addresses ?? device.addresses;
  const live = detail && !stale && !detail.stale && !detail.truncated;
  const date = new Intl.DateTimeFormat(language, {
    dateStyle: "short",
    timeStyle: "medium",
  });
  const format = new Intl.NumberFormat(language, { maximumFractionDigits: 2 })
    .format;
  const labels = (keys: string[]) =>
    keys.map((k) => t(sources[k] ?? "Unknown")).join(", ");
  const reservation =
    !reservationsStale && list?.zone === zone
      ? lookup(list, mac)?.address
      : undefined;
  return (
    <section
      tabIndex={-1}
      id="client-traffic"
      className="device-traffic"
      aria-label={t("Device traffic")}
    >
      {stale && (
        <p role="status">{t("The displayed data may be out of date.")}</p>
      )}
      <h5>
        {t("Addresses and current rates")}
        <span className="client-binding">
          {device.zone} · {device.mac}
        </span>
      </h5>
      {detail?.stale && (
        <p role="status">
          {t("Device observations are stale or unavailable.")}
        </p>
      )}
      {detail?.truncated && (
        <p>{t("Some device observations were omitted.")}</p>
      )}
      {!!detail?.unavailable.length && (
        <p>
          {t("Unavailable sources: {sources}", {
            sources: labels(detail.unavailable),
          })}
        </p>
      )}
      {addresses.length === 0 && <p>{t("No current address observation.")}</p>}
      {addresses.map((a) => {
        const rate =
          live && a.confidence === "observed" && !a.reset
            ? a.traffic
            : undefined;
        const seconds = rate ? (rate.until_ms - rate.from_ms) / 1000 : 0;
        return (
          <div key={a.ip} className="device-address">
            <b>
              {a.ip.includes(":") ? "IPv6" : "IPv4"} · {a.ip}
            </b>
            <p>
              {t(confidence[a.confidence])}
              {a.leased && " · DHCP"}
              {a.hostname && " · " + a.hostname}
              {reservation === a.ip && " · " + t("Reserved")}
              {a.nud && " · " + a.nud}
            </p>
            {!!a.conflict_sources?.length && (
              <p className="device-warning">
                {t("Conflicting sources: {sources}", {
                  sources: labels(a.conflict_sources),
                })}
              </p>
            )}
            {rate && seconds > 0 ? (
              <>
                <p>
                  {t("Sent {up} B/s · Received {down} B/s", {
                    up: format(rate.upload.bytes / seconds),
                    down: format(rate.download.bytes / seconds),
                  })}
                </p>
                <p>
                  {t("Interval traffic: {up} B sent, {down} B received", {
                    up: format(rate.upload.bytes),
                    down: format(rate.download.bytes),
                  })}{" "}
                  · {date.format(rate.from_ms)} – {date.format(rate.until_ms)}
                </p>
              </>
            ) : (
              <p>
                {t(
                  a.reset
                    ? "Counter reset. Waiting for two samples."
                    : "Rate unavailable without two confirmed samples.",
                )}
              </p>
            )}
          </div>
        );
      })}
      <div className="device-period">
        <h5>{t("Device traffic")}</h5>
        <label>
          {t("Period")}{" "}
          <select
            value={period}
            onChange={(event) => setPeriod(Number(event.target.value))}
          >
            {periods.map((p, i) => (
              <option value={i} key={p.step}>
                {t(p.title)}
              </option>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => setRetry((x) => x + 1)}>
          {t("Reload device traffic")}
        </button>
      </div>
      {detail === undefined && id && (
        <p role="status">{t("Loading devices…")}</p>
      )}
      {(detail === null || !id || history === null) && (
        <p role="alert">{t("History unavailable. Try a shorter period.")}</p>
      )}
      {history && (
        <>
          {history.total ? (
            <div className="device-volume">
              <p>
                {t("Sent by device")}
                <strong>
                  {format(history.total.upload_bytes)} {t("B")}
                </strong>
              </p>
              <p>
                {t("Received by device")}
                <strong>
                  {format(history.total.download_bytes)} {t("B")}
                </strong>
              </p>
            </div>
          ) : (
            <p>{t("No attributed traffic in this period.")}</p>
          )}
          {history.total && (
            <p>
              {history.from_ms && history.until_ms
                ? t("Latest continuous window: {start} – {end}", {
                    start: date.format(history.from_ms),
                    end: date.format(history.until_ms),
                  })
                : t("Exact sample times unavailable.")}
            </p>
          )}
          {history.partial && (
            <p>
              {t(
                "Partial coverage. Totals include measured bytes only. Gaps are not zero.",
              )}
            </p>
          )}
          {(history.stale || stale || detail?.stale || detail?.truncated) &&
            history.total && (
              <p className="device-warning">
                {t("Attribution is stale or its time is unknown.")}
              </p>
            )}
          {history.reset && (
            <p className="device-warning">
              {t("A LAN counter reset during this period.")}
            </p>
          )}
          {history.truncated && (
            <p>{t("Some sources are omitted. Use a shorter period.")}</p>
          )}
        </>
      )}
    </section>
  );
}
