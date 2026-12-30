import { useContext } from "react";
import { DeviceOriginContext } from "./deviceOriginContext";
import { useLocale } from "./locale";

type Direction = "direct" | "alternate";
export type PathPolicy = {
  priority: number;
  segment: string;
  ip?: string;
  mac?: string;
  destination: string;
  protocol: string;
  path: Direction;
  gateway?: string;
  fallback?: "direct" | "block";
};
export type PathStatus = {
  priority: number;
  selected: Direction | "block";
  table?: string;
  mark: string;
  packets: number;
};
const names = {
  direct: "Direct route",
  alternate: "Alternate gateway",
  block: "Block traffic",
};

export function PathResults({ results }: { results?: PathStatus[] }) {
  const { t } = useLocale();
  if (!results?.length)
    return <p role="status">{t("Could not verify routing policies.")}</p>;
  return (
    <ul>
      {results.map((r) => (
        <li key={r.priority}>
          #{r.priority} · {t(names[r.selected])} · {r.mark} · {r.table ?? "—"} ·{" "}
          {t("New flow matches")} {r.packets}
        </li>
      ))}
    </ul>
  );
}

export default function PathPolicies({
  rows,
  segments,
  setRows,
}: {
  rows: PathPolicy[];
  segments: string[];
  setRows: (rows: PathPolicy[]) => void;
}) {
  const { t } = useLocale();
  const client = useContext(DeviceOriginContext);
  function change(i: number, patch: Partial<PathPolicy>) {
    setRows(
      rows.map((row, index) => (index === i ? { ...row, ...patch } : row)),
    );
  }
  function add() {
    let priority = 10;
    while (rows.some((p) => p.priority === priority)) priority += 10;
    setRows([
      ...rows,
      {
        priority,
        segment: "lan",
        ...(client ? { mac: client.mac } : {}),
        destination: "",
        protocol: "any",
        path: "direct",
      },
    ]);
  }
  return (
    <>
      <legend>{t("Routing policies")}</legend>
      {!rows.length && <p>{t("No routing policies configured.")}</p>}
      <p>
        {t(
          "The lowest priority number wins. Use one alternate gateway per IP family on the active WAN. Fallback follows local neighbor failure.",
        )}
      </p>
      <p>
        {t(
          "Changes or gateway failure can redirect or interrupt existing connections. Local networks are excluded.",
        )}
      </p>
      {rows.map((row, i) => (
        <fieldset key={i}>
          <legend>
            {t("Path rule")} {i + 1}
          </legend>
          <div className="static-wan-fields">
            <label className="static-wan-field">
              {t("Rule priority")}
              <input
                type="number"
                min={1}
                max={9999}
                required
                value={row.priority || ""}
                onChange={(e) =>
                  change(i, { priority: Number(e.target.value) })
                }
              />
            </label>
            <label className="static-wan-field">
              {t("Source segment")}
              <select
                value={row.segment}
                onChange={(e) => change(i, { segment: e.target.value })}
              >
                {segments.map((s) => (
                  <option key={s} value={s}>
                    {s === "lan" ? "LAN" : s}
                  </option>
                ))}
              </select>
            </label>
            <label className="static-wan-field">
              {t("Source IP (optional)")}
              <input
                maxLength={45}
                disabled={!!row.mac}
                value={row.ip ?? ""}
                onChange={(e) => change(i, { ip: e.target.value || undefined })}
              />
            </label>
            <label className="static-wan-field">
              {t("Device MAC (optional)")}
              <input
                maxLength={17}
                disabled={!!row.ip}
                value={row.mac ?? ""}
                onChange={(e) =>
                  change(i, { mac: e.target.value || undefined })
                }
              />
            </label>
            <label className="static-wan-field">
              {t("Destination CIDR")}
              <input
                required
                maxLength={50}
                value={row.destination}
                onChange={(e) => change(i, { destination: e.target.value })}
              />
            </label>
            <label className="static-wan-field">
              {t("Traffic protocol")}
              <select
                value={row.protocol}
                onChange={(e) => change(i, { protocol: e.target.value })}
              >
                <option value="any">{t("Any protocol")}</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
              </select>
            </label>
            <label className="static-wan-field">
              {t("Outbound path")}
              <select
                value={row.path}
                onChange={(e) =>
                  change(
                    i,
                    e.target.value === "direct"
                      ? {
                          path: "direct",
                          gateway: undefined,
                          fallback: undefined,
                        }
                      : { path: "alternate", fallback: "block" },
                  )
                }
              >
                <option value="direct">{t(names.direct)}</option>
                <option value="alternate">{t(names.alternate)}</option>
              </select>
            </label>
            {row.path === "alternate" && (
              <>
                <label className="static-wan-field">
                  {t("Alternate next hop")}
                  <input
                    required
                    maxLength={45}
                    value={row.gateway ?? ""}
                    onChange={(e) => change(i, { gateway: e.target.value })}
                  />
                </label>
                <label className="static-wan-field">
                  {t("On gateway failure")}
                  <select
                    value={row.fallback}
                    onChange={(e) =>
                      change(i, {
                        fallback:
                          e.target.value === "block" ? "block" : "direct",
                      })
                    }
                  >
                    <option value="block">{t(names.block)}</option>
                    <option value="direct">{t(names.direct)}</option>
                  </select>
                </label>
              </>
            )}
          </div>
          <button
            type="button"
            className="danger-button"
            onClick={() => setRows(rows.filter((_, index) => index !== i))}
          >
            {t("Remove path rule")}
          </button>
        </fieldset>
      ))}
      <button
        type="button"
        className="refresh-button"
        disabled={rows.length >= 8}
        onClick={add}
      >
        {t("Add path rule")}
      </button>
    </>
  );
}
