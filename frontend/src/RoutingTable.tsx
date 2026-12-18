import { useState, type FormEvent } from "react";
import { useLocale } from "./locale";
import { useApi } from "./auth";

type ObservedRoute = {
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
              <td>{r.gateway ?? "—"}</td>
              <td>
                {r.interface}
                <small>{r.device}</small>
              </td>
              <td>{r.table}</td>
              <td>{r.metric}</td>
              <td>{r.protocol}</td>
              <td>{r.scope}</td>
              <td>{r.type}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function RoutingTable({ data }: { data: RoutingTableData }) {
  const { t } = useLocale();
  const api = useApi();
  const [filter, setFilter] = useState("");
  const [family, setFamily] = useState("");
  const [source, setSource] = useState("");
  const [destination, setDestination] = useState("");
  const [match, setMatch] = useState<ObservedRoute>();
  const [message, setMessage] = useState("");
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
    setMatch(undefined);
    setMessage("");
  }
  async function lookup(event: FormEvent) {
    event.preventDefault();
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
      if (lookup) setMatch(lookup);
      else setMessage("No kernel match returned for this LAN client.");
    } catch {
      setMessage("Route lookup failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <details>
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
        <fieldset disabled={busy}>
          <legend>{t("Kernel lookup from LAN")}</legend>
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
        {match && <RouteRows rows={[match]} />} {message && <p>{t(message)}</p>}
      </div>
    </details>
  );
}
