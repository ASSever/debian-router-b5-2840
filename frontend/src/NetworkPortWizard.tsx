import { useCallback, useEffect, useState } from "react";
import { useApi, type Access } from "./auth";
import { useLocale } from "./locale";
import { visibleInterval } from "./visibleInterval";
import { useUnsaved } from "./drafts";
import { usePanelRead } from "./usePanelRead";
import PanelReadNotice from "./PanelReadNotice";
import ObjectTable from "./ObjectTable";
import PortRoleChange from "./PortRoleChange";
import { usePortRoles } from "./portRoles";
import "./portWizard.css";

type Host = HTMLDivElement | null | undefined;
const CHECK_INTERVAL_MS = 5_000;
const NETWORK_REQUEST_TIMEOUT_MS = 4_000;

type InterfaceHardware = {
  presence: "present" | "missing" | "unknown";
  kind: string;
  device_id?: string;
  path?: string;
  physical_port?: string;
  driver?: string;
  duplex?: string;
  physical_wan_eligible: boolean;
};

const interfaceKinds: Record<string, string> = {
  ethernet: "Physical Ethernet",
  wifi: "Wi-Fi",
  bridge: "Bridge",
  vlan: "VLAN",
  virtual: "Virtual interface",
  tunnel: "Tunnel",
  unknown: "Unknown interface type",
};

type NetworkInterface = {
  name: string;
  operational_state: string;
  carrier: boolean | null;
  speed_mbps: number | null;
  hardware?: InterfaceHardware;
};

type NetworkInterfaceResponse = { interfaces: NetworkInterface[] };

type NetworkDHCPStatus = {
  interface: string;
  link_state: string;
  lease_state: "leased" | "link_down" | "waiting";
  addresses: string[];
  gateway: string;
  dns: string[];
};

function isNetworkInterface(value: unknown): value is NetworkInterface {
  if (typeof value !== "object" || value === null || !("name" in value)) {
    return false;
  }

  return (
    typeof value.name === "string" &&
    "operational_state" in value &&
    typeof value.operational_state === "string" &&
    "carrier" in value &&
    (typeof value.carrier === "boolean" || value.carrier === null) &&
    "speed_mbps" in value &&
    (value.speed_mbps === null ||
      (typeof value.speed_mbps === "number" &&
        Number.isInteger(value.speed_mbps) &&
        value.speed_mbps > 0)) &&
    (!("hardware" in value) || isInterfaceHardware(value.hardware))
  );
}

function isInterfaceHardware(value: unknown): value is InterfaceHardware {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const hardware = value as Record<string, unknown>;
  return (
    (hardware.presence === "present" ||
      hardware.presence === "missing" ||
      hardware.presence === "unknown") &&
    typeof hardware.kind === "string" &&
    Object.hasOwn(interfaceKinds, hardware.kind) &&
    typeof hardware.physical_wan_eligible === "boolean" &&
    ["device_id", "path", "physical_port", "driver", "duplex"].every(
      (field) =>
        hardware[field] === undefined || typeof hardware[field] === "string",
    )
  );
}

function canSelectPhysicalWAN(link: NetworkInterface): boolean {
  return (
    link.hardware?.presence === "present" &&
    link.hardware.kind === "ethernet" &&
    link.hardware.physical_wan_eligible
  );
}

function isNetworkInterfaceResponse(
  value: unknown,
): value is NetworkInterfaceResponse {
  return (
    typeof value === "object" &&
    value !== null &&
    "interfaces" in value &&
    Array.isArray(value.interfaces) &&
    value.interfaces.every(isNetworkInterface) &&
    new Set(value.interfaces.map((link) => link.name)).size ===
      value.interfaces.length
  );
}

function isNetworkDHCPStatus(value: unknown): value is NetworkDHCPStatus {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  return (
    "interface" in value &&
    typeof value.interface === "string" &&
    "link_state" in value &&
    typeof value.link_state === "string" &&
    "lease_state" in value &&
    (value.lease_state === "leased" ||
      value.lease_state === "link_down" ||
      value.lease_state === "waiting") &&
    "addresses" in value &&
    Array.isArray(value.addresses) &&
    value.addresses.every((address) => typeof address === "string") &&
    "gateway" in value &&
    typeof value.gateway === "string" &&
    "dns" in value &&
    Array.isArray(value.dns) &&
    value.dns.every((server) => typeof server === "string")
  );
}

export default function NetworkPortWizard({
  host,
  access,
  sessionKey,
}: {
  access: Access;
  host: Host;
  sessionKey: number;
}) {
  const { t } = useLocale();
  const message = {
    checking: "Checking administrator session…",
    "signed-out": "Sign in to view network interfaces and DHCP status.",
    "must-change":
      "Change the initial administrator password, then sign in again to view network details.",
    unavailable: "Unable to check access. Retrying…",
  };

  return (
    <section className="port-card" aria-labelledby="port-wizard-title">
      <h2 id="port-wizard-title">{t("Choose WAN and LAN ports")}</h2>
      {access === "signed-in" ? (
        <NetworkPortSelection host={host} key={sessionKey} />
      ) : (
        <p className="port-feedback" aria-live="polite">
          {t(message[access])}
        </p>
      )}
    </section>
  );
}

function NetworkPortSelection({ host }: { host: Host }) {
  const workstation = host !== undefined;
  const { t, measure } = useLocale();
  const api = useApi();
  const [interfaces, setInterfaces] = useState<NetworkInterface[] | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [linkBaseline, setLinkBaseline] = useState<NetworkInterface[] | null>(
    null,
  );
  const [wanInterface, setWanInterface] = useState("");
  const [lanInterface, setLanInterface] = useState("");
  const [selectionAccepted, setSelectionAccepted] = useState(false);
  const [writing, setWriting] = useState(false);
  const roles = usePortRoles(interfaces !== null && interfaces.length > 0);
  const roleControlAvailable = !!roles.state || workstation;
  const assignment = roles.state?.assignment;
  useUnsaved(
    workstation &&
      (wanInterface !== "" || lanInterface !== "") &&
      !roles.state?.pending,
  );
  const [dhcpStatus, setDHCPStatus] = useState<NetworkDHCPStatus | null>(null);
  const [dhcpLoading, setDHCPLoading] = useState(false);
  const [dhcpError, setDHCPError] = useState(false);

  const refreshInterfaces = useCallback(async () => {
    try {
      const response = await api("/api/network/interfaces", {
        method: "GET",
        headers: { Accept: "application/json" },
        timeoutMs: NETWORK_REQUEST_TIMEOUT_MS,
      });
      const value: unknown = await response.json();
      if (!response.ok || !isNetworkInterfaceResponse(value)) {
        throw new Error("The API returned an unexpected interface response.");
      }

      setInterfaces(value.interfaces);
      setLoadError(false);
      setWanInterface((current) =>
        value.interfaces.some(
          (networkInterface) =>
            networkInterface.name === current &&
            canSelectPhysicalWAN(networkInterface),
        )
          ? current
          : "",
      );
      setLanInterface((current) =>
        value.interfaces.some(
          (networkInterface) =>
            networkInterface.name === current &&
            networkInterface.hardware?.presence !== "missing",
        )
          ? current
          : "",
      );
      setSelectionAccepted(false);
      setDHCPStatus(null);
      setDHCPError(false);
    } catch {
      setLoadError(true);
      setInterfaces(null);
      setWanInterface("");
      setLanInterface("");
      setSelectionAccepted(false);
      setDHCPStatus(null);
      setDHCPError(false);
    } finally {
      setIsLoading(false);
    }
  }, [api]);

  const refreshDHCPStatus = useCallback(
    async (interfaceName: string) => {
      setDHCPLoading(true);
      try {
        const response = await api(
          "/api/network/dhcp?interface=" + encodeURIComponent(interfaceName),
          {
            method: "GET",
            headers: { Accept: "application/json" },
            timeoutMs: NETWORK_REQUEST_TIMEOUT_MS,
          },
        );
        const value: unknown = await response.json();
        if (
          !response.ok ||
          !isNetworkDHCPStatus(value) ||
          value.interface !== interfaceName
        ) {
          throw new Error("The API returned an unexpected DHCP response.");
        }
        setDHCPStatus(value);
        setDHCPError(false);
      } catch {
        setDHCPStatus(null);
        setDHCPError(true);
      } finally {
        setDHCPLoading(false);
      }
    },
    [api],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void refreshInterfaces();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [refreshInterfaces]);

  useEffect(() => {
    if (roleControlAvailable || !selectionAccepted || wanInterface === "") {
      return;
    }
    const initialCheck = window.setTimeout(
      () => void refreshDHCPStatus(wanInterface),
      0,
    );
    const stop = visibleInterval(
      () => void refreshDHCPStatus(wanInterface),
      CHECK_INTERVAL_MS,
    );
    return () => {
      window.clearTimeout(initialCheck);
      stop();
    };
  }, [
    refreshDHCPStatus,
    selectionAccepted,
    wanInterface,
    roleControlAvailable,
  ]);

  const selectedInterfacesAreDifferent =
    wanInterface !== "" &&
    lanInterface !== "" &&
    wanInterface !== lanInterface &&
    interfaces?.some(
      (networkInterface) =>
        networkInterface.name === wanInterface &&
        canSelectPhysicalWAN(networkInterface),
    ) === true &&
    interfaces?.some(
      (networkInterface) => networkInterface.name === lanInterface,
    ) === true;

  const sameInterfaceSelected =
    wanInterface !== "" && lanInterface !== "" && wanInterface === lanInterface;

  const baselinePorts = new Map(
    linkBaseline?.flatMap((link) => {
      const id = link.hardware?.device_id;
      return id && canIdentifyPort(link) ? [[id, link] as const] : [];
    }),
  );
  const missingPorts =
    interfaces === null
      ? []
      : [...baselinePorts].filter(
          ([id, previous]) =>
            !interfaces.some(
              (link) =>
                link.hardware?.device_id === id || link.name === previous.name,
            ),
        );

  function updateWanInterface(value: string) {
    setWanInterface(value);
    setSelectionAccepted(false);
    setDHCPStatus(null);
    setDHCPError(false);
  }

  function updateLanInterface(value: string) {
    setLanInterface(value);
    setSelectionAccepted(false);
  }

  function role(link: NetworkInterface) {
    if (!assignment) return "—";
    if (link.name === assignment.wan) return "WAN";
    if (link.name === assignment.lan) return "LAN";
    return link.name === assignment.management ? t("Management") : "—";
  }
  function changed(link: NetworkInterface) {
    const id = link.hardware?.device_id;
    const before = id ? baselinePorts.get(id) : undefined;
    return (
      !!before &&
      before.carrier !== null &&
      link.carrier !== null &&
      before.carrier !== link.carrier
    );
  }
  return (
    <>
      <div className="port-card-heading">
        <div>
          <p className="port-description">
            {t(
              "Review live link information and select two different interfaces.",
            )}
          </p>
        </div>
        <button
          className="refresh-button"
          type="button"
          onClick={() => {
            setIsLoading(true);
            setLoadError(false);
            void refreshInterfaces();
          }}
          disabled={isLoading || writing}
        >
          <span aria-hidden="true">↻</span>
          {isLoading ? t("Reading ports…") : t("Refresh ports")}
        </button>
      </div>

      {isLoading && interfaces === null && (
        <p className="port-feedback" aria-live="polite">
          {t("Reading network interfaces…")}
        </p>
      )}
      {loadError && (
        <p className="port-feedback port-feedback--error" role="alert">
          {t("Interface status is unavailable. Refresh to try again.")}
        </p>
      )}
      {!isLoading && !loadError && interfaces?.length === 0 && (
        <p className="port-feedback" aria-live="polite">
          {t("No network interfaces are available.")}
        </p>
      )}

      {interfaces !== null &&
        (linkBaseline !== null || interfaces.some(canIdentifyPort)) && (
          <div className="port-card-heading">
            <div className="port-description" aria-live="polite">
              {linkBaseline === null
                ? t("Capture link states to identify a physical port.")
                : t(
                    "After changing the cable connection on the spare port, refresh ports to compare link states.",
                  )}
            </div>
            <button
              type="button"
              className="refresh-button"
              disabled={isLoading || writing}
              onClick={() =>
                setLinkBaseline(linkBaseline === null ? interfaces : null)
              }
            >
              {t(
                linkBaseline === null
                  ? "Capture link states"
                  : "Clear link comparison",
              )}
            </button>
          </div>
        )}

      {missingPorts.length > 0 && (
        <ul className="interface-list" aria-label={t("Missing ports")}>
          {missingPorts.map(([id, link]) => (
            <li className="interface-row" key={id}>
              <strong>{link.name}</strong>
              <span>{t("Device missing")}</span>
            </li>
          ))}
        </ul>
      )}

      {interfaces !== null && interfaces.length > 0 && (
        <>
          {host !== undefined ? (
            <div className="port-inventory">
              <ObjectTable
                host={host}
                title="Available network interfaces"
                search="Search ports"
                rows={interfaces}
                keyOf={(link) =>
                  JSON.stringify([link.name, link.hardware?.device_id])
                }
                columns={[
                  { label: "Interface", value: (link) => link.name },
                  { label: "Port role", value: role },
                  {
                    label: "Type",
                    value: (link) =>
                      link.hardware
                        ? t(interfaceKinds[link.hardware.kind])
                        : t("Unknown"),
                  },
                  {
                    label: "Link",
                    value: (link) =>
                      t(formatLinkState(link)) +
                      (changed(link) ? " · " + t("Link changed") : ""),
                  },
                  {
                    label: "Link speed",
                    value: (link) =>
                      link.speed_mbps === null
                        ? "—"
                        : measure(link.speed_mbps, "Mbps"),
                  },
                ]}
                facts={[
                  {
                    label: "Status",
                    value: (link) => t(link.operational_state),
                  },
                  {
                    label: "Physical port",
                    value: (link) => link.hardware?.physical_port || "—",
                  },
                  {
                    label: "Hardware path",
                    value: (link) => link.hardware?.path || "—",
                  },
                  {
                    label: "Network driver",
                    value: (link) => link.hardware?.driver || "—",
                  },
                  {
                    label: "Duplex",
                    value: (link) => link.hardware?.duplex || "—",
                  },
                ]}
                filters={[
                  { label: "Port role", all: "All port roles", value: role },
                  {
                    label: "Link",
                    all: "All states",
                    value: (link) => t(formatLinkState(link)),
                  },
                ]}
                stale={isLoading || !assignment}
              />
              {assignment && (
                <ActiveLease key={assignment.wan} name={assignment.wan} />
              )}
            </div>
          ) : (
            <ul
              className="interface-list"
              aria-label={t("Available network interfaces")}
            >
              {interfaces.map((networkInterface) => {
                const hardware = networkInterface.hardware;
                const baseline = hardware?.device_id
                  ? baselinePorts.get(hardware.device_id)
                  : undefined;
                const carrierChanged =
                  baseline &&
                  baseline.carrier !== null &&
                  networkInterface.carrier !== null &&
                  baseline.carrier !== networkInterface.carrier;
                return (
                  <li className="interface-row" key={networkInterface.name}>
                    <div className="interface-name">
                      <strong>{networkInterface.name}</strong>
                      {hardware && (
                        <span>{t(interfaceKinds[hardware.kind])}</span>
                      )}
                      {hardware?.path && (
                        <code className="interface-path">{hardware.path}</code>
                      )}
                      {hardware?.physical_port && (
                        <code>{hardware.physical_port}</code>
                      )}
                      <span>{t(networkInterface.operational_state)}</span>
                    </div>
                    <div className="interface-link">
                      <span
                        className={`link-badge link-badge--${networkInterface.carrier === true ? "up" : networkInterface.carrier === false ? "down" : "unknown"}`}
                      >
                        {t(formatLinkState(networkInterface))}
                      </span>
                      <span className="interface-speed">
                        {networkInterface.speed_mbps === null
                          ? t(
                              networkInterface.carrier === false
                                ? "No negotiated speed"
                                : "Speed unknown",
                            )
                          : measure(networkInterface.speed_mbps, "Mbps")}
                      </span>
                      {carrierChanged && <strong>{t("Link changed")}</strong>}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
          <div className={workstation ? "port-editor" : undefined}>
            {workstation && <h3>{t("Review Ethernet assignment")}</h3>}
            <div className="port-selection">
              <label className="port-field" htmlFor="wan-interface">
                <span id="wan-interface-label">{t("WAN interface")}</span>
                <select
                  disabled={writing || !!roles.state?.pending}
                  id="wan-interface"
                  aria-labelledby="wan-interface-label"
                  value={wanInterface}
                  onChange={(event) => updateWanInterface(event.target.value)}
                >
                  <option value="">{t("Select an interface")}</option>
                  {interfaces
                    .filter(canSelectPhysicalWAN)
                    .map((networkInterface) => (
                      <option
                        key={networkInterface.name}
                        value={networkInterface.name}
                      >
                        {networkInterface.name}
                      </option>
                    ))}
                </select>
              </label>
              <label className="port-field" htmlFor="lan-interface">
                <span id="lan-interface-label">{t("LAN interface")}</span>
                <select
                  disabled={writing || !!roles.state?.pending}
                  id="lan-interface"
                  aria-labelledby="lan-interface-label"
                  value={lanInterface}
                  onChange={(event) => updateLanInterface(event.target.value)}
                >
                  <option value="">{t("Select an interface")}</option>
                  {interfaces
                    .filter((link) => link.hardware?.presence !== "missing")
                    .map((networkInterface) => (
                      <option
                        key={networkInterface.name}
                        value={networkInterface.name}
                      >
                        {networkInterface.name}
                      </option>
                    ))}
                </select>
              </label>
            </div>

            <PortRoleChange
              wan={interfaces.find(({ name }) => name === wanInterface)}
              lan={interfaces.find(({ name }) => name === lanInterface)}
              roles={roles}
              setWriting={setWriting}
              workstation={workstation}
              reading={isLoading}
              key={JSON.stringify([
                wanInterface,
                lanInterface,
                ...[wanInterface, lanInterface].map(
                  (name) =>
                    interfaces.find((link) => link.name === name)?.hardware
                      ?.device_id,
                ),
              ])}
              clearSelection={() => {
                updateWanInterface("");
                updateLanInterface("");
              }}
            />
          </div>
          {sameInterfaceSelected && (
            <p className="port-feedback port-feedback--error" role="alert">
              {t("WAN and LAN must use different interfaces.")}
            </p>
          )}
          {!roleControlAvailable && (
            <div className="port-action-row">
              <p className="port-help">
                {t(
                  "This confirms the selection in the page only. It does not change network settings.",
                )}
              </p>
              <button
                className="refresh-button"
                type="button"
                disabled={!selectedInterfacesAreDifferent}
                onClick={() => setSelectionAccepted(true)}
              >
                {t("Confirm selection")}
              </button>
            </div>
          )}
          {!roleControlAvailable &&
            selectionAccepted &&
            selectedInterfacesAreDifferent && (
              <>
                <p
                  className="port-feedback port-feedback--success"
                  role="status"
                >
                  {t(
                    "Port selection accepted. Network settings have not been applied.",
                  )}
                </p>
                <section aria-labelledby="wan-dhcp-title">
                  <h3 id="wan-dhcp-title">{t("WAN DHCP status")}</h3>
                  {dhcpLoading && dhcpStatus === null && (
                    <p className="port-feedback" role="status">
                      {t("Reading the current WAN DHCP lease…")}
                    </p>
                  )}
                  {dhcpError && (
                    <p
                      className="port-feedback port-feedback--error"
                      role="alert"
                    >
                      {t(
                        "WAN DHCP status is unavailable. Refresh to try again.",
                      )}
                    </p>
                  )}
                  {dhcpStatus !== null && (
                    <div aria-live="polite">
                      <p>
                        {dhcpStatus.lease_state === "leased"
                          ? t("DHCP lease acquired")
                          : dhcpStatus.lease_state === "link_down"
                            ? t("WAN link is down")
                            : t("Waiting for a DHCP lease")}
                      </p>
                      <p>
                        {t("Address:") + " "}
                        {dhcpStatus.addresses.join(", ") || "—"}
                      </p>
                      <p>
                        {t("Gateway:") + " "}
                        {dhcpStatus.gateway || "—"}
                      </p>
                      <p>DNS: {dhcpStatus.dns.join(", ") || "—"}</p>
                    </div>
                  )}
                  <button
                    className="refresh-button"
                    type="button"
                    disabled={dhcpLoading}
                    onClick={() => void refreshDHCPStatus(wanInterface)}
                  >
                    {dhcpLoading ? t("Refreshing…") : t("Refresh DHCP status")}
                  </button>
                  <p className="port-help">
                    {t(
                      "Status is read from systemd-networkd. This page does not apply or change network settings.",
                    )}
                  </p>
                </section>
              </>
            )}
        </>
      )}
    </>
  );
}

function formatLinkState(networkInterface: NetworkInterface): string {
  if (networkInterface.hardware?.presence === "missing") {
    return "Device missing";
  }
  if (networkInterface.carrier === true) {
    return "Link detected";
  }
  if (networkInterface.carrier === false) {
    return "No link";
  }
  return "Link unknown";
}

function canIdentifyPort(link: NetworkInterface): boolean {
  return canSelectPhysicalWAN(link) && Boolean(link.hardware?.device_id);
}

function ActiveLease({ name }: { name: string }) {
  const { t } = useLocale();
  const [lease, setLease] = useState<NetworkDHCPStatus>();
  const receive = useCallback(
    (value: unknown) => {
      if (!isNetworkDHCPStatus(value) || value.interface !== name)
        throw new Error("Unexpected WAN interface");
      setLease(value);
    },
    [name],
  );
  const read = usePanelRead("/api/network/dhcp?role=wan", receive, {
    timeoutMs: NETWORK_REQUEST_TIMEOUT_MS,
  });
  return (
    <section className="port-lease" aria-labelledby="wan-dhcp-title">
      <h3 id="wan-dhcp-title">
        {t("WAN DHCP status")} · {name}
      </h3>
      {lease && !read.denied && (
        <dl>
          <div>
            <dt>{t("Status")}</dt>
            <dd>
              {t(
                lease.lease_state === "leased"
                  ? "DHCP lease acquired"
                  : lease.lease_state === "link_down"
                    ? "WAN link is down"
                    : "Waiting for a DHCP lease",
              )}
            </dd>
          </div>
          <div>
            <dt>{t("IP address")}</dt>
            <dd>{lease.addresses.join(", ") || "—"}</dd>
          </div>
          <div>
            <dt>{t("Gateway")}</dt>
            <dd>{lease.gateway || "—"}</dd>
          </div>
          <div>
            <dt>DNS</dt>
            <dd>{lease.dns.join(", ") || "—"}</dd>
          </div>
        </dl>
      )}
      <PanelReadNotice
        read={read}
        stale={!!lease}
        refresh="Refresh DHCP status"
        loading="Reading the current WAN DHCP lease…"
        failure="WAN DHCP status is unavailable. Refresh to try again."
      />
    </section>
  );
}
