import ChartTable from "./ChartTable";
import { periods } from "./trafficPeriods";
import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import "./trafficHistory.css";

type Volume = { download_bytes: number; upload_bytes: number };
type Bucket = Volume & {
  start: number;
  observed_ms: number;
  reset: boolean;
  unknown: boolean;
  truncated: boolean;
};
type Entry = Volume & {
  address: string;
  segment: string;
  generation: string;
  device_id?: string;
};
type History = {
  step: number;
  buckets: Bucket[];
  totals: Entry[];
  truncated: boolean;
};
type Group = Volume & { label: string; addresses: Set<string> };

function groupEntries(entries: Entry[], bySegment: boolean) {
  const map = new Map<string, Group>();
  for (const e of entries) {
    const key = bySegment ? e.segment : e.device_id || e.address;
    const g = map.get(key) ?? {
      label: key,
      addresses: new Set<string>(),
      download_bytes: 0,
      upload_bytes: 0,
    };
    g.addresses.add(e.address);
    g.download_bytes += e.download_bytes;
    g.upload_bytes += e.upload_bytes;
    map.set(key, g);
  }
  return [...map.values()].sort(
    (a, b) =>
      b.download_bytes + b.upload_bytes - a.download_bytes - a.upload_bytes,
  );
}

export default function TrafficHistory({
  at,
  stale,
  workspace = false,
}: {
  workspace?: boolean;
  at: string;
  stale: boolean;
}) {
  const { t, language } = useLocale();
  const api = useApi();
  const [period, setPeriod] = useState(0);
  const [result, setResult] = useState<{
    path: string;
    data: History | null;
  } | null>(null);
  const { step, count } = periods[period];
  const to = (Math.floor(Date.parse(at) / 1000 / step) + 1) * step;
  const from = to - step * count;
  const path =
    "/api/dashboard/history?from=" + from + "&to=" + to + "&step=" + step;
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      try {
        const response = await api(path, { signal, timeoutMs: 8000 });
        const data: History | null = response.ok ? await response.json() : null;
        if (!signal.aborted)
          setResult({
            path,
            data:
              data?.step === step &&
              Array.isArray(data.buckets) &&
              data.buckets.length === count &&
              data.buckets.every(
                (bucket, i) => bucket?.start === from + i * step,
              ) &&
              Array.isArray(data.totals)
                ? data
                : null,
          });
      } catch {
        if (!signal.aborted) setResult({ path, data: null });
      }
    }
    void load();
    return () => controller.abort();
  }, [api, path, step, count, at, from]);
  return (
    <section className="traffic-window" aria-labelledby="traffic-heading">
      <div className="traffic-heading">
        <h3 tabIndex={-1} id="traffic-heading">
          {t("LAN traffic history")}
        </h3>
        <label>
          {t("Period")}{" "}
          <select
            value={period}
            onChange={(event) => setPeriod(Number(event.target.value))}
          >
            {periods.map((p, i) => (
              <option key={p.step} value={i}>
                {t(p.title)}
              </option>
            ))}
          </select>
        </label>
      </div>
      {workspace && Number.isFinite(to) && (
        <div className="history-bounds">
          {[from, to].map((seconds, i) => {
            const date = new Date(seconds * 1000);
            return (
              <div key={i}>
                <span>
                  {t(i === 0 ? "Start, UTC" : "End, UTC (exclusive)")}
                </span>
                <time dateTime={date.toISOString()}>
                  {date.toLocaleString(language, {
                    timeZone: "UTC",
                    hourCycle: "h23",
                  })}
                </time>
              </div>
            );
          })}
          <div>
            <span>{t("Bucket width")}</span>
            <strong>{t("{seconds} s", { seconds: String(step) })}</strong>
          </div>
        </div>
      )}
      {stale && (
        <p role="status">{t("History ends at the last saved sample.")}</p>
      )}
      {result?.path !== path ? (
        <p>{t("Loading measurements…")}</p>
      ) : result.data ? (
        <HistoryContents
          key={period}
          history={result.data}
          workspace={workspace}
        />
      ) : (
        <p role="status">{t("History unavailable. Try a shorter period.")}</p>
      )}
    </section>
  );
}

function HistoryContents({
  history,
  workspace,
}: {
  history: History;
  workspace: boolean;
}) {
  const { t, number, language } = useLocale();
  const { buckets, totals } = history;
  const [segments, setSegments] = useState(false);
  const groups = groupEntries(totals, segments);
  const bytes = (n: number) =>
    n >= 1e9
      ? number(n / 1e9) + " " + t("GB")
      : n >= 1e6
        ? number(n / 1e6) + " " + t("MB")
        : n >= 1e3
          ? number(n / 1e3) + " " + t("kB")
          : number(n) + " " + t("B");
  const exact = (n: number) =>
    new Intl.NumberFormat(language).format(n) + " " + t("B");
  const measured = buckets.filter((b) => b.observed_ms > 0);
  const missing =
    measured.length !== buckets.length ||
    buckets.some((b) => b.unknown || b.reset);
  const total = (key: keyof Volume) =>
    measured.reduce((sum, b) => sum + b[key], 0);
  return (
    <>
      {workspace && <h4>{t("Measured volume")}</h4>}
      <div className="traffic-volumes">
        {(["download_bytes", "upload_bytes"] as const).map((key, i) => (
          <div key={key}>
            <span>{t(i === 0 ? "Download" : "Upload")}</span>
            <strong
              data-bytes={measured.length ? total(key) : undefined}
              title={measured.length ? exact(total(key)) : undefined}
            >
              {measured.length ? bytes(total(key)) : t("Unavailable")}
            </strong>
          </div>
        ))}
      </div>
      {workspace && <h4>{t("Mean rate in the selected interval")}</h4>}
      <RatePlot workspace={workspace} buckets={buckets} step={history.step} />
      {missing && (
        <p className="traffic-note">
          {t(
            "Partial coverage. Totals include measured bytes only. Gaps are not zero.",
          )}
        </p>
      )}
      {history.truncated && (
        <p role="status">
          {t("Some sources are omitted. Use a shorter period.")}
        </p>
      )}
      <div className="traffic-switch">
        {[false, true].map((value) => (
          <button
            type="button"
            key={String(value)}
            aria-pressed={segments === value}
            onClick={() => setSegments(value)}
          >
            {t(value ? "Segments" : "Devices and addresses")}
          </button>
        ))}
      </div>
      {groups.length ? (
        <table className="traffic-table">
          <thead>
            <tr>
              <th scope="col">{t(segments ? "LAN prefix" : "Device or IP")}</th>
              <th scope="col">{t("Download")}</th>
              <th scope="col">{t("Upload")}</th>
            </tr>
          </thead>
          <tbody>
            {groups.map((g) => (
              <tr key={g.label}>
                <th
                  scope="row"
                  data-label={t(segments ? "LAN prefix" : "Device or IP")}
                >
                  {segments ? (
                    g.label === "unknown" ? (
                      t("Unknown")
                    ) : (
                      g.label
                    )
                  ) : (
                    <>
                      {!g.addresses.has(g.label) && (
                        <small title={g.label}>ID {g.label.slice(0, 10)}</small>
                      )}
                      {[...g.addresses].join(", ")}
                    </>
                  )}
                </th>
                <td
                  data-label={t("Download")}
                  title={exact(g.download_bytes)}
                  data-bytes={g.download_bytes}
                >
                  {bytes(g.download_bytes)}
                </td>
                <td
                  data-label={t("Upload")}
                  title={exact(g.upload_bytes)}
                  data-bytes={g.upload_bytes}
                >
                  {bytes(g.upload_bytes)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>{t("No attributed traffic in this period.")}</p>
      )}
      <p className="traffic-note">
        {t(
          "Only confirmed addresses share a device ID. One device may have several IPs.",
        )}
      </p>
    </>
  );
}

function RatePlot({
  buckets,
  step,
  workspace,
}: {
  buckets: Bucket[];
  step: number;
  workspace: boolean;
}) {
  const { t, number, language } = useLocale();
  const [stamp, setStamp] = useState<number | null>(null);
  const known = (b: Bucket) => b.observed_ms > 0 && !b.unknown && !b.reset;
  const rate = (b: Bucket, k: keyof Volume) =>
    known(b) ? (b[k] * 8000) / b.observed_ms : null;
  const rates = buckets.map((b) => [
    rate(b, "download_bytes"),
    rate(b, "upload_bytes"),
  ]);
  const max = Math.max(1, ...rates.flat().map((n) => n ?? 0));
  const selected = buckets.findIndex((b) => b.start === stamp);
  const i = selected < 0 ? buckets.length - 1 : selected;
  const speed = (v: number | null) =>
    v === null
      ? t("Unavailable")
      : v >= 1e6
        ? number(v / 1e6) + " " + t("Mbit/s")
        : v >= 1000
          ? number(v / 1000) + " " + t("kbit/s")
          : number(v) + " " + t("bit/s");
  const date = (b: Bucket) =>
    new Date(b.start * 1000).toLocaleString(language, {
      ...(workspace && {
        timeZone: "UTC",
        timeZoneName: "short",
        year: "numeric",
        hourCycle: "h23" as const,
      }),
      day: "numeric",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
      second: step === 30 ? "2-digit" : undefined,
    });
  return (
    <>
      <div className="dashboard-legend">
        <span>
          {t("Download")} {speed(rates[i][0])}
        </span>
        <span>
          {t("Upload")} {speed(rates[i][1])}
        </span>
      </div>
      <div className="traffic-axis">
        <span>{date(buckets[i])}</span>
        <span>
          {t("Scale 0–")}
          {speed(max)}
        </span>
      </div>
      <div
        className="traffic-graph dashboard-plot"
        role="img"
        aria-label={t("LAN download and upload in bits per second")}
        onClick={(event) => {
          const bounds = event.currentTarget.getBoundingClientRect();
          const position = Math.floor(
            ((event.clientX - bounds.left) / bounds.width) * buckets.length,
          );
          setStamp(
            buckets[Math.max(0, Math.min(position, buckets.length - 1))].start,
          );
        }}
      >
        {rates.map((pair, j) => (
          <div
            key={buckets[j].start}
            data-gap={pair[0] === null || undefined}
            data-selected={i === j || undefined}
          >
            {pair.map(
              (v, k) =>
                v !== null && (
                  <span
                    key={k}
                    className={"dashboard-bar dashboard-bar-" + k}
                    style={{
                      height:
                        v === 0 ? "2px" : Math.max(2, (v / max) * 100) + "%",
                    }}
                  />
                ),
            )}
          </div>
        ))}
      </div>
      <ChartTable
        title={t("LAN download and upload in bits per second")}
        columns={[t("Download"), t("Upload")]}
        rows={() =>
          buckets.map((b, index) => [
            date(b),
            speed(rates[index][0]),
            speed(rates[index][1]),
          ])
        }
      />
      <input
        type="range"
        aria-label={t("Inspect interval")}
        aria-valuetext={date(buckets[i])}
        min="0"
        max={buckets.length - 1}
        value={i}
        onChange={(e) => setStamp(buckets[Number(e.target.value)].start)}
      />
      <div className="traffic-axis">
        <span>{date(buckets[0])}</span>
        <span>{date(buckets[buckets.length - 1])}</span>
      </div>
    </>
  );
}
