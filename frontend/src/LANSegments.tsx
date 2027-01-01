import { useCallback, useState } from "react";
import ExternalAP from "./ExternalAP";
import { usePanelRead } from "./usePanelRead";
import PanelReadNotice from "./PanelReadNotice";
import { useFormTransaction } from "./networkTransaction";
import "./lanSegments.css";
import { useLocale } from "./locale";

type Segment = {
  id: string;
  cidr: string;
  gateway: string;
  l2: string;
  managed: boolean;
  vlan_id?: number;
  role?: string;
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

function SegmentRow({
  segment,
  current,
}: {
  segment: Segment;
  current: boolean;
}) {
  const { t } = useLocale();
  const { id, l2, cidr, gateway, dhcp, vlan_id: vid, dependencies } = segment;
  return (
    <article className="lan-segment" aria-label={id}>
      <header>
        <strong>
          {vid ? `VLAN ${vid}` : "LAN"}
          {vid && segment.role
            ? " · " + t(segment.role === "guest" ? "Guest VLAN" : "IoT VLAN")
            : null}
        </strong>
        <code>
          {id} · {l2}
        </code>
      </header>
      <dl className="lan-facts">
        <div>
          <dt>{t("Subnet")}</dt>
          <dd>{cidr}</dd>
        </div>
        <div>
          <dt>{t("Gateway")}</dt>
          <dd>{gateway}</dd>
        </div>
        <div>
          <dt>{t("DHCP pool")}</dt>
          <dd>
            {!segment.managed
              ? t("LAN profile unmanaged")
              : dhcp?.enabled
                ? dhcp.pool_start + "–" + dhcp.pool_end
                : t("DHCP disabled")}
          </dd>
        </div>
      </dl>
      <details data-removal="">
        <summary>
          {t("Segment removal plan")} ·{" "}
          {dependencies.length
            ? t("Dependencies")
            : vid
              ? t("LAN bridge")
              : t("Active LAN")}
        </summary>
        {dependencies.length > 0 && (
          <>
            <p>{t("Review dependencies before removing a segment.")}</p>
            <ul>
              {dependencies.map(({ kind, count }) => (
                <li key={kind}>
                  {t(dependencyNames[kind] ?? kind)} · {count}
                </li>
              ))}
            </ul>
          </>
        )}
        <p>
          {t(
            vid
              ? "Remove this VLAN in the bridge settings, then preview and apply the LAN profile."
              : "Removing the active LAN segment is unavailable.",
          )}
        </p>
        {vid && (
          <p>
            {t(
              "Review tagged ports, PVIDs, routes and firewall references. Only a fresh LAN preview can check the draft.",
            )}
          </p>
        )}
        {current && segment.managed && (
          <button
            type="button"
            className="refresh-button"
            onClick={() => document.getElementById("lan-bridge")?.focus()}
          >
            {t("Go to bridge settings")}
          </button>
        )}
      </details>
    </article>
  );
}

export default function LANSegments() {
  const { t } = useLocale();
  const [inventory, setInventory] = useState<Inventory>();
  const clock = useFormTransaction("lan");
  const receive = useCallback((value: Inventory) => {
    if (
      typeof value?.management_interface !== "string" ||
      !Array.isArray(value.segments) ||
      !value.segments.every(
        (s) =>
          s &&
          [s.id, s.l2, s.gateway, s.cidr].every((v) => typeof v === "string") &&
          typeof s.managed === "boolean" &&
          Array.isArray(s.dependencies) &&
          s.dependencies.every(
            (dep) =>
              typeof dep?.kind === "string" &&
              Number.isInteger(dep.count) &&
              dep.count >= 0,
          ),
      )
    )
      throw new Error();
    setInventory(value);
  }, []);
  const read = usePanelRead("/api/network/lan/segments", receive, {
    revision: clock.revision,
    paused: clock.changing,
    timeoutMs: 8000,
  });
  const current = !read.loading && !read.error && !clock.changing;
  return (
    <section
      className="static-wan-form lan-profile lan-segments"
      aria-label={t("LAN segments")}
    >
      <div className="wan-heading">
        <h4>{t("LAN segments")}</h4>
        <PanelReadNotice
          read={read}
          loading="Loading LAN segments…"
          refresh="Refresh LAN segments"
          failure="The LAN segment inventory is unavailable."
          stale={!!inventory}
        />
      </div>
      {inventory && !read.denied && (
        <>
          <p>
            {t("Management port")} ·{" "}
            <code>{inventory.management_interface}</code>
          </p>
          {!inventory.segments.length && (
            <p>{t("No IPv4 LAN segment is currently assigned.")}</p>
          )}
          {inventory.segments.map((segment) => (
            <SegmentRow key={segment.id} segment={segment} current={current} />
          ))}
        </>
      )}
      {!read.denied && <ExternalAP key={clock.revision ?? "none"} />}
    </section>
  );
}
