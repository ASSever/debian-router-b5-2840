import DeviceProfileEditor from "./DeviceProfileEditor";
import { visibleInterval } from "./visibleInterval";
import { DraftContext } from "./drafts";
import { useCallback, useContext, useEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useReservations } from "./dhcpReservations";
import DeviceReservationForm from "./DeviceReservationForm";
import DeviceTraffic, { type Address } from "./DeviceTraffic";
import IGDPanel from "./IGDPanel";
import DeviceActions from "./DeviceActions";
import { confirmedAddresses } from "./deviceOriginContext";
import { DevicePaths, IsolatedClients } from "./PathEditor";

type Settings = {
  name: string;
  comment: string;
  offline_after_minutes: number;
};
export type Profile = Settings & {
  zone: string;
  mac: string;
  revision: number;
  first_seen?: number;
  last_seen?: number;
};
export type Device = Profile & {
  device_id?: string;
  addresses: Address[];
  presence: keyof typeof presenceLabels;
};
export type Snapshot = {
  devices: Device[];
  observed_at: string | null;
  stale: boolean;
  truncated: boolean;
  unavailable: string[];
};
const endpoint = "/api/network/lan/devices";
const presenceLabels = {
  observed: "Seen in neighbor cache",
  unknown: "Unknown",
  offline: "Likely offline",
} as const;
const sourceLabels: Record<string, string> = {
  dhcp: "DHCP leases",
  neighbors: "LAN neighbors",
  reservations: "DHCP reservations",
  traffic: "Traffic",
};
const deviceKey = (profile: Profile) => profile.zone + "/" + profile.mac;

export default function DeviceRegistryPanel({
  igdFocus = "",
  deviceId = "",
  isolated = "",
}: { igdFocus?: string; deviceId?: string; isolated?: string } = {}) {
  const { t, language } = useLocale();
  const api = useApi();
  const { list: reservations } = useReservations();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [refresh, setRefresh] = useState(0);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [choice, setChoice] = useState<Device>();
  const card = useRef<HTMLElement>(null);
  const { switchItem } = useContext(DraftContext);
  const [saving, setSaving] = useState(false);
  const [readFailed, setReadFailed] = useState(false);
  const sequence = useRef(0);
  const verifying = useRef(false);
  const [profileVersion, setProfileVersion] = useState(0);

  // A poll started before PATCH must not replace the verification snapshot.
  const read = useCallback(
    async (signal?: AbortSignal, verify = false) => {
      if (verifying.current) return;
      if (verify) verifying.current = true;
      const version = ++sequence.current;
      try {
        const response = await api(endpoint, { signal, timeoutMs: 5000 });
        if (!response.ok) throw new Error("Cannot read device registry");
        const data: Snapshot = await response.json();
        if (!Array.isArray(data.devices) || !Array.isArray(data.unavailable))
          throw new Error("Invalid device registry");
        if (version !== sequence.current || signal?.aborted) return;
        setSnapshot(data);
        setReadFailed(false);
        if (verify) setProfileVersion((value) => value + 1);
        return data;
      } catch {
        if (version === sequence.current && !signal?.aborted)
          setReadFailed(true);
      } finally {
        if (verify) verifying.current = false;
      }
    },
    [api],
  );

  useEffect(() => {
    const controller = new AbortController();
    const update = () => void read(controller.signal);
    update();
    const stop = visibleInterval(update, 15_000);
    return () => {
      controller.abort();
      stop();
    };
  }, [read, refresh, reservations]);

  const found = snapshot?.devices.find((device) =>
    choice
      ? deviceKey(device) === deviceKey(choice)
      : deviceId && device.device_id === deviceId,
  );
  if (found && !choice) setChoice(found);
  const selected = found ?? choice;
  const selection = selected ? deviceKey(selected) : "";
  const stale =
    !found || readFailed || !!snapshot?.stale || !!snapshot?.truncated;
  useEffect(() => {
    if (selection) card.current?.focus();
  }, [selection]);

  const term = search.trim().toLowerCase();
  const rows = snapshot?.devices.filter(
    (device) =>
      (filter === "all" || device.presence === filter) &&
      [
        device.name,
        device.comment,
        device.mac,
        device.zone,
        ...device.addresses.flatMap((address) => [
          address.ip,
          address.hostname ?? "",
        ]),
      ].some((value) => value.toLowerCase().includes(term)),
  );
  const date = new Intl.DateTimeFormat(language, {
    dateStyle: "medium",
    timeStyle: "short",
  });

  return (
    <section className="static-wan-form" aria-label={t("Device registry")}>
      <h3>{t("Device registry")}</h3>
      <IGDPanel devices focus={igdFocus} />
      <IsolatedClients initial={isolated} />
      {(choice || deviceId) && snapshot && !found && (
        <p role="alert">
          {t("The router no longer has this device in the registry.")}
        </p>
      )}
      <div className="static-wan-fields">
        <label className="static-wan-field">
          {t("Search devices")}
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>
        <label className="static-wan-field">
          {t("Device presence")}
          <select
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
          >
            <option value="all">{t("All devices")}</option>
            {Object.entries(presenceLabels).map(([key, label]) => (
              <option key={key} value={key}>
                {t(label)}
              </option>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => setRefresh((value) => value + 1)}>
          {t("Refresh devices")}
        </button>
      </div>
      {readFailed && (
        <p role="alert">{t("The device registry is unavailable.")}</p>
      )}
      {!snapshot && !readFailed && <p role="status">{t("Loading devices…")}</p>}
      {snapshot?.observed_at && (
        <p>
          {t("Observed {time}", {
            time: date.format(new Date(snapshot.observed_at)),
          })}
        </p>
      )}
      {snapshot?.stale && (
        <p role="status">
          {t("Device observations are stale or unavailable.")}
        </p>
      )}
      {!!snapshot?.unavailable.length && (
        <p>
          {t("Unavailable sources: {sources}", {
            sources: snapshot.unavailable
              .map((source) => t(sourceLabels[source] ?? "Unknown"))
              .join(", "),
          })}
        </p>
      )}
      {snapshot?.truncated && (
        <p role="status">{t("Some device observations were omitted.")}</p>
      )}
      {rows?.length === 0 && <p>{t("No matching devices.")}</p>}
      {!!rows?.length && (
        <div className="lan-neighbors-table">
          <table className="ui-table">
            <thead>
              <tr>
                <th scope="col">{t("Device")}</th>
                <th scope="col">{t("IP address")}</th>
                <th scope="col">{t("Device presence")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((device) => (
                <tr key={deviceKey(device)}>
                  <td data-label={t("Device")}>
                    <button
                      type="button"
                      disabled={saving}
                      aria-expanded={deviceKey(device) === selection}
                      aria-controls={
                        deviceKey(device) === selection
                          ? "selected-device"
                          : undefined
                      }
                      onClick={() => {
                        if (selection === deviceKey(device)) return;
                        switchItem("device", () => {
                          setChoice(device);
                        });
                      }}
                    >
                      {device.name || device.mac}
                    </button>
                  </td>
                  <td data-label={t("IP address")}>
                    {device.addresses.map((address) => address.ip).join(", ") ||
                      "—"}
                  </td>
                  <td data-label={t("Device presence")}>
                    {t(presenceLabels[device.presence])}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && (
        <section
          ref={card}
          tabIndex={-1}
          id="selected-device"
          aria-label={t("Device details")}
        >
          <h4>{selected.name || selected.mac}</h4>
          <p>
            {selected.zone} · {selected.mac}
          </p>
          {selected.comment && <p>{selected.comment}</p>}
          <p>
            {t("First seen")}{" "}
            {selected.first_seen
              ? date.format(selected.first_seen * 1000)
              : "—"}{" "}
            · {t("Last seen")}{" "}
            {selected.last_seen ? date.format(selected.last_seen * 1000) : "—"}
          </p>
          <DeviceTraffic
            key={"traffic:" + deviceKey(selected)}
            device={selected}
            observedAt={snapshot?.observed_at}
            refresh={refresh + profileVersion}
            stale={stale}
          />
          <DeviceProfileEditor
            key={"profile:" + selection}
            current={readFailed ? undefined : found}
            onBusy={setSaving}
            readBack={async () =>
              (await read(undefined, true))?.devices.find(
                (row) => deviceKey(row) === selection,
              )
            }
          />

          <DeviceReservationForm
            key={reservations?.zone + "/" + deviceKey(selected)}
            zone={selected.zone}
            mac={selected.mac}
            observedAddresses={
              stale
                ? []
                : confirmedAddresses(selected).filter((ip) => !ip.includes(":"))
            }
          />
          <DeviceActions
            key={deviceKey(selected) + ":" + (refresh + profileVersion)}
            device={selected}
            stale={stale}
          />
          {!stale && (
            <DevicePaths
              key={deviceKey(selected)}
              device={deviceKey(selected)}
            />
          )}
        </section>
      )}
    </section>
  );
}
