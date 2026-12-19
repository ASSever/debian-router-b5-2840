import { useEffect, useState } from "react";
import ExternalAP from "./ExternalAP";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type Segment = {
  id: string;
  cidr: string;
  gateway: string;
  l2: string;
  managed: boolean;
  vlan_id?: number;
  dhcp: { enabled: boolean; pool_start: string; pool_end: string } | null;
  dependencies: { kind: string; count: number }[];
};
type Inventory = { management_interface: string; segments: Segment[] };

const dependencyNames: Record<string, string> = {
  reservations: "DHCP reservations",
  dns_records: "DNS records",
  dns_policy: "DNS policy",
  firewall: "Firewall rules",
  routing: "Routes",
};

export default function LANSegments() {
  const api = useApi();
  const { t } = useLocale();
  const [inventory, setInventory] = useState<Inventory>();
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    void api("/api/network/lan/segments", {
      signal: controller.signal,
      timeoutMs: 8_000,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error("LAN segment inventory unavailable");
        const data = (await response.json()) as Inventory;
        if (!Array.isArray(data.segments))
          throw new Error("Invalid LAN inventory");
        if (!controller.signal.aborted) {
          setInventory(data);
          setFailed(false);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setInventory(undefined);
          setFailed(true);
        }
      });
    return () => controller.abort();
  }, [api, refresh]);

  return (
    <section className="static-wan-form" aria-label={t("LAN segments")}>
      <h4>{t("LAN segments")}</h4>
      <ExternalAP />
      <button type="button" onClick={() => setRefresh((value) => value + 1)}>
        {t("Refresh LAN segments")}
      </button>
      {failed ? (
        <p role="alert">{t("The LAN segment inventory is unavailable.")}</p>
      ) : !inventory ? (
        <p role="status">{t("Loading LAN segments…")}</p>
      ) : (
        <>
          <p>
            {t("Management port")} · {inventory.management_interface}
          </p>
          {inventory.segments.length === 0 && (
            <p>{t("No IPv4 LAN segment is currently assigned.")}</p>
          )}
          {inventory.segments.map((segment) => (
            <div key={segment.id}>
              <p>
                {segment.id} · {segment.l2} · {segment.cidr} · {t("Gateway")}{" "}
                {segment.gateway}
              </p>
              <p>
                {segment.managed
                  ? segment.dhcp?.enabled
                    ? `DHCP ${segment.dhcp.pool_start}–${segment.dhcp.pool_end}`
                    : t("DHCP disabled")
                  : t("LAN profile unmanaged")}
              </p>
              <details>
                <summary>{t("Segment removal plan")}</summary>
                {segment.dependencies.length > 0 && (
                  <>
                    <p>{t("Review dependencies before removing a segment.")}</p>
                    <ul>
                      {segment.dependencies.map(({ kind, count }) => (
                        <li key={kind}>
                          {t(dependencyNames[kind] ?? kind)} · {count}
                        </li>
                      ))}
                    </ul>
                  </>
                )}
                <p>
                  {t(
                    segment.vlan_id === undefined
                      ? "Removing the active LAN segment is unavailable."
                      : "Remove this VLAN in the bridge settings, then preview and apply the LAN profile.",
                  )}
                </p>
              </details>
            </div>
          ))}
        </>
      )}
    </section>
  );
}
