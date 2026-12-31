import { useId } from "react";
import { useLocale } from "./locale";

type Sample = { time: string; rx: number | null; tx: number | null };
const width = 600;
const baseline = 146;

// Samples are spaced by 30 seconds. Break the line across a missed tick,
// even when the collector can still estimate a rate over the longer interval.
function runs(samples: Sample[], field: "rx" | "tx", max: number) {
  const first = Date.parse(samples[0].time);
  const span = Date.parse(samples[samples.length - 1].time) - first;
  const groups: { x: number; y: number; value: number; time: string }[][] = [];
  let previous: number | undefined;
  for (const sample of samples) {
    const value = sample[field],
      time = Date.parse(sample.time);
    if (value === null || !Number.isFinite(value) || !Number.isFinite(time)) {
      previous = undefined;
      continue;
    }
    if (previous === undefined || time - previous > 45000 || time <= previous)
      groups.push([]);
    groups[groups.length - 1].push({
      x: span > 0 ? 4 + ((width - 8) * (time - first)) / span : width / 2,
      y: baseline - ((baseline - 5) * value) / max,
      value,
      time: sample.time,
    });
    previous = time;
  }
  return groups;
}

export default function RatePlot({
  samples,
  max,
}: {
  samples: Sample[];
  max: number;
}) {
  const id = useId();
  const { language, measure } = useLocale();
  return (
    <svg
      viewBox={`0 0 ${width} 150`}
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      {(["rx", "tx"] as const).map((field) => (
        <g key={field} className={"rate-" + field}>
          <defs>
            <linearGradient id={id + field} x2="0" y2="100%">
              <stop stopColor="currentColor" stopOpacity=".25" />
              <stop offset="1" stopColor="currentColor" stopOpacity=".025" />
            </linearGradient>
          </defs>
          {runs(samples, field, max).map((group, i) => {
            const coords = group.map(({ x, y }) => x + "," + y).join(" ");
            return (
              <g key={i} data-run={field}>
                {group.length > 1 && (
                  <>
                    <polygon
                      fill={`url(#${id + field})`}
                      points={
                        group[0].x +
                        "," +
                        baseline +
                        " " +
                        coords +
                        " " +
                        group[group.length - 1].x +
                        "," +
                        baseline
                      }
                    />
                    <polyline
                      stroke="currentColor"
                      vectorEffect="non-scaling-stroke"
                      strokeWidth="1.8"
                      points={coords}
                      fill="none"
                    />
                  </>
                )}
                {group.map(({ x, y, value, time }, n) => (
                  <circle
                    key={n}
                    cx={x}
                    cy={y}
                    r={group.length === 1 || value === 0 ? 2.7 : 1.55}
                    data-rate={value === 0 ? "zero" : undefined}
                    fill="currentColor"
                  >
                    <title>
                      {new Date(time).toLocaleTimeString(language)} ·{" "}
                      {field.toUpperCase()} {measure(value, "B/s")}
                    </title>
                  </circle>
                ))}
              </g>
            );
          })}
        </g>
      ))}
    </svg>
  );
}
