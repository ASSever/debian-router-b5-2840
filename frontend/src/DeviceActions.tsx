import { deviceTargets } from "./sections";
import { useEffect, useState } from "react";
import DeviceLink from "./DeviceLink";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useReservations } from "./dhcpReservations";
import { confirmedAddresses } from "./deviceOriginContext";
import type { Device } from "./DeviceRegistryPanel";
import type { Status as Firewall } from "./FirewallPanel";
import type { Status as Rules } from "./FirewallRulesPanel";
import { checkedStatus, type Status as Queue } from "./sqm";
import type { Status as Routing } from "./RoutingPanel";
import type { Panel } from "./vpn";

type Evidence = {
  firewall?: Firewall;
  rules?: Rules;
  routing?: Routing;
  queue?: Queue;
  client?: Panel["client"];
};

export default function DeviceActions({
  device,
  stale,
}: {
  device: Device;
  stale: boolean;
}) {
  const { t } = useLocale();
  const { list, stale: lanStale } = useReservations();
  const ips = confirmedAddresses(device);
  const primary = !lanStale && list?.zone === device.zone;
  return (
    <section
      tabIndex={-1}
      id="client-actions"
      aria-label={t("Client actions")}
      className="device-traffic client-actions"
    >
      <h5>
        {t("Client actions")}
        <span className="client-binding">
          {device.zone} · {device.mac}
        </span>
      </h5>
      {stale || !device.device_id || !ips.length ? (
        <p role="status">{t("Cannot confirm this client. Reopen its card.")}</p>
      ) : !primary ? (
        <p>{t("The active LAN zone could not be matched.")}</p>
      ) : (
        <Actions device={device} ips={ips} key={ips.join("/")} />
      )}
      <p>
        {t(
          "Temporary IGD openings belong to isolated clients. Check them in the separate IGD panel.",
        )}
      </p>
    </section>
  );
}

function Actions({ device, ips }: { device: Device; ips: string[] }) {
  const { t } = useLocale();
  const api = useApi();
  const [request, reload] = useState(0);
  const [data, setData] = useState<Evidence>();
  useEffect(() => {
    if (!request) return;
    const c = new AbortController();
    const { signal } = c;
    async function read<T>(path: string): Promise<T | undefined> {
      try {
        const r = await api("/api/" + path, { signal, timeoutMs: 4000 });
        if (r.ok) return await r.json();
      } catch {
        /* Each unavailable owner is shown separately. */
      }
    }
    async function load() {
      const [firewall, queue, vpn] = await Promise.all([
        read<Firewall>("network/firewall"),
        read<Queue>("network/sqm")
          .then((value) => value && checkedStatus(value))
          .catch(() => undefined),
        read<Panel>("vpn/status"),
      ]);
      if (signal.aborted) return;
      const [rules, routing] = firewall?.enabled
        ? await Promise.all([
            read<Rules>("network/firewall/rules"),
            read<Routing>("network/routing"),
          ])
        : [];
      if (!signal.aborted)
        setData({ firewall, rules, routing, queue, client: vpn?.client });
    }
    void load();
    return () => c.abort();
  }, [api, request]);
  const loading = request > 0 && !data;
  const { firewall, rules, routing, queue, client } = data ?? {};
  const state = {
    deviceId: device.device_id,
    binding: { zone: device.zone, mac: device.mac, addresses: ips },
  };
  const match = (mac?: string) => mac?.toLowerCase() === device.mac;
  const config = rules?.rules;
  const index =
    config?.devices?.findIndex((r) => r.zone === "lan" && match(r.mac)) ?? -1;
  const access = rules?.device_states?.[index]?.action;
  const forwards = (config?.forwards ?? []).filter(
    (f) => f.enabled !== false && ips.includes(f.lan_address),
  );
  const policies = (config?.policy ?? []).filter(
    (r) => r.enabled && r.source_zone === "lan" && match(r.source_mac),
  );
  const paths = (routing?.config?.paths ?? []).filter(
    (p) =>
      p.segment === "lan" &&
      (p.mac ? match(p.mac) : !p.ip || ips.includes(p.ip)),
  );
  const limit = queue?.profile?.clients?.find((c) => match(c.mac));
  const selected = client?.profile?.selected;
  const vpnMatch =
    selected &&
    match(selected.mac) &&
    [selected.ipv4, selected.ipv6]
      .filter(Boolean)
      .every((ip) => ips.includes(ip));
  const editable = firewall?.enabled && !firewall.pending;
  const unknown = t("Unavailable");
  return (
    <>
      <button
        type="button"
        disabled={loading}
        onClick={() => {
          setData(undefined);
          reload((n) => n + 1);
        }}
      >
        {t("Check access, limits, VPN and rules")}
      </button>
      {loading && <p role="status">{t("Loading…")}</p>}
      {data && (
        <>
          <p>
            {t(
              "Snapshot at last check. Shared rules can also affect this client.",
            )}
          </p>
          <div className="client-checks">
            <div>
              <h6>{t("Device internet access")}</h6>
              {firewall?.enabled === false ? (
                <p>
                  {t(
                    "Firewall disabled. Access and forwarding cannot be confirmed.",
                  )}
                </p>
              ) : !config ? (
                <p role="alert">{t("Firewall rules are unavailable.")}</p>
              ) : (
                <>
                  <p>
                    {index < 0
                      ? t("No device restrictions configured.")
                      : !access
                        ? t("Effective rule unavailable")
                        : t(
                            access === "block"
                              ? "Internet blocked"
                              : "Subject to normal firewall rules",
                          )}
                  </p>
                  {policies.map((r, i) => (
                    <p key={i}>
                      {r.family} · {r.destination_zone} · {r.protocol} ·{" "}
                      {r.destination_cidr || "*"} · {r.action}
                    </p>
                  ))}
                  <h6>{t("Enabled forwards to confirmed addresses")}</h6>
                  {forwards.length === 0 && <p>{t("No matching entries.")}</p>}
                  {forwards.map((r, i) => (
                    <p key={i}>
                      {r.protocol} · {r.wan_port}
                      {r.wan_end ? "–" + r.wan_end : ""} → {r.lan_address}:
                      {r.lan_port}
                    </p>
                  ))}
                  {!rules?.policy_editable && (
                    <p>{t("Device rules require an active zone policy.")}</p>
                  )}
                  {editable && config.revision ? (
                    <DeviceLink to={deviceTargets.firewall} state={state}>
                      {t("Review firewall and forwards")}
                    </DeviceLink>
                  ) : (
                    <p>
                      {t(
                        "A pending change or missing revision prevents editing.",
                      )}
                    </p>
                  )}
                </>
              )}
            </div>
            <div>
              <h6>{t("Routing policies")}</h6>
              {!routing?.config ? (
                <p>{t("Could not verify routing policies.")}</p>
              ) : (
                <>
                  {!paths.length && <p>{t("No matching entries.")}</p>}
                  {paths.map((r) => (
                    <p key={r.priority}>
                      #{r.priority} · {r.mac || r.ip || "LAN"} → {r.destination}{" "}
                      · {r.protocol} ·{" "}
                      {t(
                        r.path === "direct"
                          ? "Direct route"
                          : "Alternate gateway",
                      )}
                    </p>
                  ))}
                  {editable && routing.revision ? (
                    <DeviceLink to={deviceTargets.routing} state={state}>
                      {t("Review shared routing policies")}
                    </DeviceLink>
                  ) : (
                    <p>
                      {t(
                        "A pending change or missing revision prevents editing.",
                      )}
                    </p>
                  )}
                </>
              )}
            </div>
            <div>
              <h6>SQM</h6>
              {!queue ? (
                <p>{t("SQM status unavailable.")}</p>
              ) : queue.lan !== device.zone ||
                (!queue.profile &&
                  (!queue.available || !queue.clients_available)) ? (
                <p>{t("LAN classification unavailable.")}</p>
              ) : (
                <>
                  <p>
                    {limit
                      ? t("Upload {up} · Download {down} kbit/s", {
                          up: limit.up_kbit,
                          down: limit.down_kbit,
                        }) +
                        " · " +
                        t(limit.priority)
                      : t("No individual limit.")}
                  </p>
                  {queue.profile && (
                    <p>
                      {t(
                        queue.active
                          ? "Review the active shared queue before changing limits."
                          : "Configured queue is inactive.",
                      )}
                    </p>
                  )}
                  {queue.revision && (
                    <DeviceLink to={deviceTargets.internet} state={state}>
                      {t("Review client limits")}
                    </DeviceLink>
                  )}
                </>
              )}
            </div>
            <div>
              <h6>VPN</h6>
              {!client || client.stale ? (
                <p>{t("VPN status unavailable.")}</p>
              ) : (
                <>
                  <p>
                    {!selected
                      ? t("No client profile selected.")
                      : !vpnMatch
                        ? t(
                            "Selected VPN profile does not match this MAC and its confirmed addresses.",
                          )
                        : t(
                            client.active
                              ? "Client tunnel active"
                              : "Client tunnel inactive",
                          ) +
                          " · " +
                          selected.mode +
                          " · " +
                          (client.kill_switch || unknown)}
                  </p>
                  <DeviceLink to={deviceTargets.vpn} state={state}>
                    {t("Review VPN selection")}
                  </DeviceLink>
                </>
              )}
            </div>
          </div>
        </>
      )}
    </>
  );
}
