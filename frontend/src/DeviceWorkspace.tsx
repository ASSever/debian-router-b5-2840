import type { ComponentProps } from "react";
import DeviceRegistryPanel from "./DeviceRegistryPanel";
import DHCPLeasesPanel from "./DHCPLeasesPanel";
import DHCPReservationsPanel from "./DHCPReservationsPanel";
import LANNeighborsPanel from "./LANNeighborsPanel";
import { InspectorHost } from "./inspectorHost";
import { useLocale } from "./locale";
import "./deviceWorkspace.css";

const sections = [
  ["device-registry", "Client registry"],
  ["device-reservations", "DHCP reservations"],
  ["device-leases", "DHCP leases"],
  ["device-neighbors", "LAN neighbors"],
] as const;

export default function DeviceWorkspace(
  props: ComponentProps<typeof DeviceRegistryPanel>,
) {
  const { t } = useLocale();
  const workstation = props.host !== undefined;
  function show(id: string, search = false) {
    const section = document.getElementById(id);
    const target = search
      ? section?.querySelector<HTMLInputElement>("input[type=search]")
      : section;
    target?.focus({ preventScroll: true });
    section?.scrollIntoView({ block: "start" });
  }
  // An address observation may be older than the registry or refer to a
  // different zone. Filter by MAC and leave identity selection with the user.
  function find(mac: string) {
    props.updateFilters({ search: mac, filter: "all" });
    show("device-registry", true);
  }
  const findClient = workstation ? find : undefined;
  return (
    <>
      {workstation && (
        <div
          role="group"
          aria-label={t("Address sources")}
          className="device-sources"
        >
          {sections.map(([key, name]) => (
            <button
              type="button"
              className="refresh-button"
              key={key}
              aria-controls={key}
              onClick={() => show(key)}
            >
              {t(name)}
            </button>
          ))}
        </div>
      )}
      <DeviceRegistryPanel {...props} />
      <DHCPReservationsPanel findClient={findClient} />
      <DHCPLeasesPanel findClient={findClient} />
      <InspectorHost.Provider value={props.host}>
        <LANNeighborsPanel />
      </InspectorHost.Provider>
    </>
  );
}
