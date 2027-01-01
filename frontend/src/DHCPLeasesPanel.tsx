import { lookup, useReservations } from "./dhcpReservations";
import { visibleInterval } from "./visibleInterval";
import { useCallback, useEffect, useState } from "react";
import { usePanelRead } from "./usePanelRead";
import PanelReadNotice from "./PanelReadNotice";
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

function Assignment({ mac }: { mac: string }) {
  const { t } = useLocale();
  const { list, busy, stale } = useReservations();
  const address = lookup(list, mac)?.address;
  return (
    <td data-label={t("Reserved IPv4 address")}>
      {busy
        ? t("Loading…")
        : stale || !list
          ? t("Unavailable")
          : (address ?? "—")}
    </td>
  );
}

export default function DHCPLeasesPanel({
  findClient,
}: {
  findClient?: (mac: string) => void;
}) {
  const { t, language } = useLocale();
  const [previous, setSnapshot] = useState<Snapshot>();
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("address");
  const [descending, setDescending] = useState(false);
  const [serverTime, setServerTime] = useState(0);

  const receive = useCallback((data: Snapshot) => {
    const observed = Date.parse(data?.observed_at);
    if (
      !Number.isFinite(observed) ||
      (data.source_updated_at !== null &&
        !Number.isFinite(Date.parse(data.source_updated_at))) ||
      !Number.isSafeInteger(data.skipped_rows) ||
      data.skipped_rows < 0 ||
      !Array.isArray(data.entries) ||
      !data.entries.every(
        (row) =>
          typeof row?.address === "string" &&
          typeof row.mac === "string" &&
          (row.client_id === undefined || typeof row.client_id === "string") &&
          (row.hostname === undefined || typeof row.hostname === "string") &&
          (row.expires_at === null ||
            (Number.isSafeInteger(row.expires_at) &&
              Number.isFinite(new Date(row.expires_at * 1000).getTime()))),
      )
    )
      throw new Error("Invalid leases");
    setServerTime(observed);
    setSnapshot(data);
  }, []);
  const read = usePanelRead("/api/network/lan/leases", receive, {
    timeoutMs: 8_000,
  });
  const snapshot = read.denied ? undefined : previous;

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
    <section
      id="device-leases"
      tabIndex={findClient ? -1 : undefined}
      className="static-wan-form"
      aria-label={t("Active DHCP leases")}
    >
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
      </div>
      <PanelReadNotice
        read={read}
        loading="Loading DHCP leases…"
        failure="DHCP leases are unavailable."
        refresh="Refresh leases"
        stale={!!snapshot}
        empty={
          snapshot && !snapshot.source_updated_at
            ? "The DHCP lease file is not present."
            : active?.length === 0
              ? "No active DHCP leases."
              : rows?.length === 0
                ? "No matching DHCP leases."
                : undefined
        }
        partial={
          snapshot?.skipped_rows
            ? {
                text: "Skipped invalid lease rows: {count}",
                values: { count: snapshot.skipped_rows },
              }
            : undefined
        }
      />
      {snapshot?.source_updated_at && (
        <p>
          {t("Lease file updated {time}", {
            time: date.format(new Date(snapshot.source_updated_at)),
          })}
        </p>
      )}
      {!!rows?.length && (
        <table
          className="ui-table dhcp-leases-table"
          aria-label={t("Active DHCP leases")}
        >
          <thead>
            <tr>
              <th scope="col">{t("IP address")}</th>
              {findClient && <th scope="col">{t("Reserved IPv4 address")}</th>}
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
                {findClient && <Assignment mac={lease.mac} />}
                <td data-label={t("Hostname")}>{lease.hostname || "—"}</td>
                <td data-label={t("MAC address")}>
                  {findClient ? (
                    <button
                      type="button"
                      className="find-client"
                      aria-label={t("Find {mac} in registry", {
                        mac: lease.mac,
                      })}
                      onClick={() => findClient(lease.mac)}
                    >
                      {lease.mac}
                    </button>
                  ) : (
                    lease.mac
                  )}
                </td>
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
