import { useEffect, useState } from "react";
import { useApi } from "./auth";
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
  const api = useApi();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    void api("/api/network/lan/neighbors", {
      signal: controller.signal,
      timeoutMs: 5_000,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error("Cannot read LAN neighbors");
        const data: Snapshot = await response.json();
        if (!controller.signal.aborted) setSnapshot(data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => controller.abort();
  }, [api, refresh]);

  return (
    <section className="static-wan-form" aria-label={t("LAN neighbors")}>
      <h3>{t("LAN neighbors")}</h3>
      <p>
        {t(
          "ARP and NDP states describe the router's neighbor cache. Device connectivity is not checked here.",
        )}
      </p>
      <button
        type="button"
        disabled={!snapshot && !failed}
        onClick={() => {
          setSnapshot(undefined);
          setFailed(false);
          setRefresh((old) => old + 1);
        }}
      >
        {t("Refresh neighbors")}
      </button>
      {failed && <p role="alert">{t("LAN neighbors are unavailable.")}</p>}
      {!snapshot && !failed && (
        <p role="status">{t("Loading LAN neighbors…")}</p>
      )}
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
      {snapshot?.truncated && (
        <p role="status">{t("Only the first 256 LAN neighbors are shown.")}</p>
      )}
      {snapshot?.entries.length === 0 && (
        <p>{t("No LAN neighbors in the router cache.")}</p>
      )}
      {!!snapshot?.entries.length && (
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
