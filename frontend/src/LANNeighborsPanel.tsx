import { useCallback, useContext, useState } from "react";
import { InspectorHost } from "./inspectorHost";
import ObjectTable from "./ObjectTable";
import { usePanelRead } from "./usePanelRead";
import PanelReadNotice from "./PanelReadNotice";
import { useLocale } from "./locale";

type Neighbor = {
  address: string;
  ifindex: number;
  zone?: string;
  mac?: string;
  state: string;
};

type Snapshot = {
  interface: string;
  observed_at: string;
  entries: Neighbor[];
  truncated: boolean;
};

export default function LANNeighborsPanel() {
  const { t, language } = useLocale();
  const host = useContext(InspectorHost);
  const [previous, setSnapshot] = useState<Snapshot>();

  const receive = useCallback((data: Snapshot) => {
    if (
      !Number.isFinite(Date.parse(data?.observed_at)) ||
      typeof data.interface !== "string" ||
      typeof data.truncated !== "boolean" ||
      !Array.isArray(data.entries) ||
      !data.entries.every(
        (row) =>
          typeof row?.address === "string" &&
          Number.isSafeInteger(row.ifindex) &&
          typeof row.state === "string" &&
          (row.zone === undefined || typeof row.zone === "string") &&
          (row.mac === undefined || typeof row.mac === "string"),
      )
    )
      throw new Error("Invalid neighbors");
    setSnapshot(data);
  }, []);
  const read = usePanelRead("/api/network/lan/neighbors", receive, {
    timeoutMs: 5_000,
  });
  const snapshot = read.denied ? undefined : previous;

  return (
    <section
      id="device-neighbors"
      tabIndex={host === undefined ? undefined : -1}
      className="static-wan-form"
      aria-label={t("LAN neighbors")}
    >
      <h3>{t("LAN neighbors")}</h3>
      <p>
        {t(
          "ARP and NDP states describe the router's neighbor cache. Device connectivity is not checked here.",
        )}
      </p>
      <PanelReadNotice
        read={read}
        loading="Loading LAN neighbors…"
        failure="LAN neighbors are unavailable."
        refresh="Refresh neighbors"
        stale={!!snapshot}
        partial={
          snapshot?.truncated
            ? "Only the first 256 LAN neighbors are shown."
            : undefined
        }
        empty={
          snapshot?.entries.length === 0
            ? "No LAN neighbors in the router cache."
            : undefined
        }
      />
      {snapshot && (
        <p>
          {snapshot.interface} ·{" "}
          {t("Observed {time}", {
            time: new Intl.DateTimeFormat(language, {
              dateStyle: "medium",
              timeStyle: "medium",
            }).format(new Date(snapshot.observed_at)),
          })}
        </p>
      )}
      {snapshot && host !== undefined && (
        <ObjectTable
          host={host}
          title="LAN neighbors"
          search="Search neighbors"
          rows={snapshot.entries}
          keyOf={(row) =>
            JSON.stringify([
              snapshot.interface,
              row.ifindex,
              row.address,
              row.zone,
              row.mac,
            ])
          }
          stale={!!read.error}
          columns={[
            {
              label: "IP address",
              value: (row) => row.address + (row.zone ? "%" + row.zone : ""),
            },
            { label: "MAC address", value: (row) => row.mac || "—" },
            { label: "Interface index", value: (row) => String(row.ifindex) },
            {
              label: "NUD state",
              value: (row) =>
                row.state === "unknown" ? t("Unknown") : row.state,
            },
          ]}
          filters={[
            {
              label: "Address family",
              all: "All families",
              value: (row) => (row.address.includes(":") ? "IPv6" : "IPv4"),
            },
            {
              label: "NUD state",
              all: "All states",
              value: (row) => row.state,
            },
          ]}
        />
      )}
      {host === undefined && !!snapshot?.entries.length && (
        <div className="lan-neighbors-table">
          <table className="ui-table" aria-label={t("LAN neighbors")}>
            <thead>
              <tr>
                <th scope="col">{t("IP address")}</th>
                <th scope="col">{t("MAC address")}</th>
                <th scope="col">{t("Interface index")}</th>
                <th scope="col">{t("NUD state")}</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.entries.map((entry) => (
                <tr key={entry.address}>
                  <td data-label={t("IP address")}>
                    {entry.address}
                    {entry.zone ? "%" + entry.zone : ""}
                  </td>
                  <td data-label={t("MAC address")}>{entry.mac || "—"}</td>
                  <td data-label={t("Interface index")}>{entry.ifindex}</td>
                  <td data-label={t("NUD state")}>
                    {entry.state === "unknown" ? t("Unknown") : entry.state}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
