import { useState, useCallback } from "react";
import { useLocale } from "./locale";
import { usePanelRead } from "./usePanelRead";
import type { Point } from "./Dashboard";

export default function SystemResources() {
  const { t, measure, language } = useLocale();
  const [started, start] = useState(false);
  const [sample, setSample] = useState<Point>();
  const receive = useCallback(
    (history: { points: Point[]; stale: boolean }) => {
      const last = Array.isArray(history?.points)
        ? history.points.at(-1)
        : undefined;
      if (
        history?.stale !== false ||
        !last?.system ||
        !Number.isFinite(Date.parse(last.sampled_at))
      )
        throw Error();
      setSample(last);
    },
    [],
  );
  const read = usePanelRead("/api/dashboard", receive, {
    paused: !started,
    timeoutMs: 8000,
  });
  const metrics = sample?.system;
  function space(value: Point["system"]["disk"]) {
    return value &&
      Number.isSafeInteger(value.total_bytes) &&
      value.total_bytes > 0 &&
      Number.isSafeInteger(value.used_bytes) &&
      value.used_bytes >= 0 &&
      value.used_bytes <= value.total_bytes
      ? measure(value.used_bytes / 2 ** 30, "GiB") +
          " / " +
          measure(value.total_bytes / 2 ** 30, "GiB")
      : t("Unavailable");
  }
  const cpu = metrics?.cpu_percent,
    temp = metrics?.temperature_c;
  return (
    <div data-resources="" className="node-block">
      <div className="node-head">
        <h3>{t("System resources")}</h3>
        <button
          type="button"
          className="refresh-button"
          disabled={started && read.blocked}
          onClick={() => (started ? read.refresh() : start(true))}
        >
          {t("Read resource sample")}
        </button>
      </div>
      {!started ? (
        <p>{t("Read the latest monitoring sample on demand.")}</p>
      ) : read.loading ? (
        <p role="status">{t("Loading…")}</p>
      ) : read.error ? (
        <p role="alert">
          {t("No current resource sample. Check monitoring and try again.")}
        </p>
      ) : (
        sample && (
          <div role="status">
            <time dateTime={sample.sampled_at}>
              {new Date(sample.sampled_at).toLocaleString(language, {
                timeZone: "UTC",
              })}{" "}
              UTC
            </time>
            <dl className="node-resources">
              {[
                [
                  "CPU",
                  measure(
                    typeof cpu === "number" && cpu >= 0 && cpu <= 100
                      ? cpu
                      : null,
                    "%",
                  ),
                ],
                [
                  "CPU temperature",
                  measure(
                    typeof temp === "number" && Number.isFinite(temp)
                      ? temp
                      : null,
                    "°C",
                  ),
                ],
                ["RAM used", space(metrics?.memory ?? null)],
                ["Storage used", space(metrics?.disk ?? null)],
              ].map(([label, value]) => (
                <div key={label}>
                  <dt>{t(label)}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>
          </div>
        )
      )}
    </div>
  );
}
