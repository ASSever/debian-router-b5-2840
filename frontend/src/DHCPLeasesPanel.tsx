import { visibleInterval } from "./visibleInterval";
import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type Lease = {
  address: string;
  mac: string;
  client_id?: string;
  hostname?: string;
  expires_at: number | null;
};

type Snapshot = {
  entries: Lease[];
  observed_at: string;
  source_updated_at: string | null;
  skipped_rows: number;
};

const sortFields = [
  ["address", "IP address"],
  ["hostname", "Hostname"],
  ["mac", "MAC address"],
  ["expires_at", "Lease expiry"],
] as const;
type SortKey = (typeof sortFields)[number][0];

function ipv4(address: string) {
  return address
    .split(".")
    .reduce((number, octet) => number * 256 + Number(octet), 0);
}

function compare(a: Lease, b: Lease, key: SortKey): number {
  switch (key) {
    case "address":
      return ipv4(a.address) - ipv4(b.address);
    case "expires_at":
      return (
        (a.expires_at ?? Number.MAX_SAFE_INTEGER) -
        (b.expires_at ?? Number.MAX_SAFE_INTEGER)
      );
    default:
      return (a[key] ?? "").localeCompare(b[key] ?? "");
  }
}

export default function DHCPLeasesPanel() {
  const { t, language } = useLocale();
  const api = useApi();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("address");
  const [descending, setDescending] = useState(false);
  const [serverTime, setServerTime] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    void api("/api/network/lan/leases", {
      signal: controller.signal,
      timeoutMs: 8_000,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error("Cannot read DHCP leases");
        const data: Snapshot = await response.json();
        if (!controller.signal.aborted) {
          setServerTime(Date.parse(data.observed_at));
          setSnapshot(data);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => controller.abort();
  }, [api, refresh]);

  useEffect(() => {
    if (!snapshot) return;
    const observed = Date.parse(snapshot.observed_at);
    const started = performance.now();
    const stop = visibleInterval(
      () => setServerTime(observed + performance.now() - started),
      1000,
    );
    return () => stop();
  }, [snapshot]);

  const term = search.trim().toLowerCase();
  const active = snapshot?.entries.filter(
    (lease) =>
      lease.expires_at === null || lease.expires_at * 1000 > serverTime,
  );
  const rows = active
    ?.filter((lease) =>
      [lease.address, lease.mac, lease.hostname, lease.client_id].some(
        (value) => value?.toLowerCase().includes(term),
      ),
    )
    .sort(
      (a, b) =>
        (descending ? -1 : 1) *
        (compare(a, b, sortKey) || compare(a, b, "address")),
    );
  const date = new Intl.DateTimeFormat(language, {
    dateStyle: "medium",
    timeStyle: "medium",
  });

  return (
    <section className="static-wan-form" aria-label={t("Active DHCP leases")}>
      <h3>{t("Active DHCP leases")}</h3>
      <p>
        {t(
          "A lease records an address assignment. Device connectivity is not checked here.",
        )}
      </p>
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("Search leases")}
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>
        <label className="static-wan-field">
          {t("Sort by")}
          <select
            value={sortKey}
            onChange={(event) => setSortKey(event.target.value as SortKey)}
          >
            {sortFields.map(([key, label]) => (
              <option key={key} value={key}>
                {t(label)}
              </option>
            ))}
          </select>
        </label>
        <label>
          <input
            type="checkbox"
            checked={descending}
            onChange={(event) => setDescending(event.target.checked)}
          />
          {t("Descending")}
        </label>
        <button
          type="button"
          disabled={!snapshot && !failed}
          onClick={() => {
            setSnapshot(undefined);
            setFailed(false);
            setRefresh((old) => old + 1);
          }}
        >
          {t("Refresh leases")}
        </button>
      </div>
      {failed && <p role="alert">{t("DHCP leases are unavailable.")}</p>}
      {!snapshot && !failed && <p role="status">{t("Loading DHCP leases…")}</p>}
      {snapshot && !snapshot.source_updated_at && (
        <p>{t("The DHCP lease file is not present.")}</p>
      )}
      {snapshot?.source_updated_at && (
        <p>
          {t("Lease file updated {time}", {
            time: date.format(new Date(snapshot.source_updated_at)),
          })}
        </p>
      )}
      {!!snapshot?.skipped_rows && (
        <p>
          {t("Skipped invalid lease rows: {count}", {
            count: snapshot.skipped_rows,
          })}
        </p>
      )}
      {active?.length === 0 && <p>{t("No active DHCP leases.")}</p>}
      {!!active?.length && rows?.length === 0 && (
        <p>{t("No matching DHCP leases.")}</p>
      )}
      {!!rows?.length && (
        <table
          className="ui-table dhcp-leases-table"
          aria-label={t("Active DHCP leases")}
        >
          <thead>
            <tr>
              <th scope="col">{t("IP address")}</th>
              <th scope="col">{t("Hostname")}</th>
              <th scope="col">{t("MAC address")}</th>
              <th scope="col">{t("DHCP client identifier")}</th>
              <th scope="col">{t("Lease expiry")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((lease) => (
              <tr key={lease.address}>
                <td data-label={t("IP address")}>{lease.address}</td>
                <td data-label={t("Hostname")}>{lease.hostname || "—"}</td>
                <td data-label={t("MAC address")}>{lease.mac}</td>
                <td data-label={t("DHCP client identifier")}>
                  {lease.client_id || "—"}
                </td>
                <td data-label={t("Lease expiry")}>
                  {lease.expires_at === null
                    ? t("Unlimited lease")
                    : date.format(lease.expires_at * 1000)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
