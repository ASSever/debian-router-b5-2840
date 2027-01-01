import { useState, type FormEvent } from "react";
import { useLocale } from "./locale";
import { validEntry } from "./routingView";
import { useApi } from "./auth";

export type ObservedRoute = {
  family: string;
  destination: string;
  gateway?: string;
  device?: string;
  interface: string;
  table: string;
  metric: number;
  protocol: string;
  scope: string;
  type: string;
};
export type RoutingTableData = {
  observed_routes?: ObservedRoute[] | null;
  routes_truncated?: boolean;
  lookup?: ObservedRoute;
};

function RouteRows({ rows }: { rows: ObservedRoute[] }) {
  const { t } = useLocale();
  return (
    <div
      className="routing-table"
      role="region"
      aria-label={t("Route entries")}
      tabIndex={0}
    >
      <table>
        <thead>
          <tr>
            {[
              "Destination",
              "Next hop",
              "Interface",
              "Table",
              "Metric",
              "Protocol",
              "Scope",
              "Type",
            ].map((k) => (
              <th key={k} scope="col">
                {t(k)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <th scope="row">
                {r.destination}
                <small>{r.family}</small>
              </th>
              <td>
                <span>{t("Next hop")}</span>
                <bdi>{r.gateway ?? "—"}</bdi>
              </td>
              <td>
                <span>{t("Interface")}</span>
                <div>
                  {r.interface}
                  <small>{r.device}</small>
                </div>
              </td>
              <td>
                <span>{t("Table")}</span>
                <bdi>{r.table}</bdi>
              </td>
              <td>
                <span>{t("Metric")}</span>
                <bdi>{r.metric}</bdi>
              </td>
              <td>
                <span>{t("Protocol")}</span>
                <bdi>{r.protocol}</bdi>
              </td>
              <td>
                <span>{t("Scope")}</span>
                <bdi>{r.scope}</bdi>
              </td>
              <td>
                <span>{t("Type")}</span>
                <bdi>{r.type}</bdi>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function RoutingTable({
  data,
  refreshing,
}: {
  data: RoutingTableData;
  refreshing: boolean;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [filter, setFilter] = useState("");
  const [family, setFamily] = useState("");
  const [source, setSource] = useState("");
  const [destination, setDestination] = useState("");
  const [result, setResult] = useState<{
    snapshot: RoutingTableData;
    match?: ObservedRoute;
    message?: string;
  }>();
  // A slow lookup belongs to its original kernel snapshot.
  const current = !refreshing && result?.snapshot === data ? result : undefined;
  const [busy, setBusy] = useState(false);
  const visible = data.observed_routes?.filter(
    (r) =>
      (!family || r.family === family) &&
      Object.values(r)
        .join(" ")
        .toLowerCase()
        .includes(filter.trim().toLowerCase()),
  );
  function reset() {
    setResult(undefined);
  }
  async function lookup(event: FormEvent) {
    event.preventDefault();
    if (refreshing || busy || document.hidden) return;
    const setMessage = (message: string) =>
      setResult({ snapshot: data, message });
    reset();
    setBusy(true);
    try {
      const query = new URLSearchParams({
        source: source.trim(),
        destination: destination.trim(),
      });
      const response = await api("/api/network/routing?" + query, {
        timeoutMs: 20000,
      });
      if (!response.ok) {
        setMessage(
          response.status === 400
            ? "Check both IP addresses and their family."
            : "Route lookup failed.",
        );
        return;
      }
      const { lookup }: RoutingTableData = await response.json();
      if (lookup && validEntry(lookup))
        setResult({ snapshot: data, match: lookup });
      else if (lookup) setMessage("Route lookup failed.");
      else setMessage("No kernel match returned for this LAN client.");
    } catch {
      setMessage("Route lookup failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <details id="kernel-table">
      <summary>{t("Kernel routing table")}</summary>
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("Address family")}
          <select value={family} onChange={(e) => setFamily(e.target.value)}>
            <option value="">{t("All")}</option>
            <option>IPv4</option>
            <option>IPv6</option>
          </select>
        </label>
        <label className="static-wan-field">
          {t("Filter routes")}
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </label>
      </div>
      {visible && (
        <p className="route-count">
          {t("Displayed routes · {shown} of {total}", {
            shown: visible.length,
            total: data.observed_routes?.length ?? 0,
          })}
        </p>
      )}
      {data.routes_truncated && (
        <p role="status">{t("Only the first 512 routes are shown.")}</p>
      )}
      {!visible ? (
        <p role="alert">{t("Routing table unavailable.")}</p>
      ) : visible.length ? (
        <RouteRows rows={visible} />
      ) : (
        <p>{t("No matching routes.")}</p>
      )}
      <form onSubmit={(event) => void lookup(event)}>
        <fieldset disabled={busy || refreshing}>
          <legend>{t("Kernel lookup from LAN")}</legend>
          <p>
            {t(
              "Kernel selection without a policy mark. This query sends no test traffic.",
            )}
          </p>
          <div className="static-wan-fields">
            <label className="static-wan-field">
              {t("LAN client IP")}
              <input
                required
                maxLength={45}
                value={source}
                onChange={(e) => {
                  reset();
                  setSource(e.target.value);
                }}
              />
            </label>
            <label className="static-wan-field">
              {t("Destination IP")}
              <input
                required
                maxLength={45}
                value={destination}
                onChange={(e) => {
                  reset();
                  setDestination(e.target.value);
                }}
              />
            </label>
          </div>
          <button className="refresh-button" type="submit">
            {t(busy ? "Looking up…" : "Look up route")}
          </button>
        </fieldset>
      </form>
      <div aria-live="polite">
        {current?.match && <RouteRows rows={[current.match]} />}{" "}
        {current?.message && <p>{t(current.message)}</p>}
      </div>
    </details>
  );
}
