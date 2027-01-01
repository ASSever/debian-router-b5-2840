import RegistryProfile, { type ClientSection } from "./RegistryProfile";
import { usePanelDialog } from "./usePanelDialog";
import "./registry.css";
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

type Filters = { search: string; filter: string };
function validKey(row: Device) {
  return (
    typeof row.zone === "string" &&
    typeof row.mac === "string" &&
    /^[a-zA-Z0-9_.-]{1,15}$/.test(row.zone) &&
    /^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/.test(row.mac) &&
    row.mac !== "00:00:00:00:00:00" &&
    Number.isSafeInteger(row.revision) &&
    row.revision >= 0
  );
}

// An ambiguous zone/MAC pair or ID must never resolve to the first row.
function indexDevices(rows: Device[]) {
  const byKey = new Map<string, Device | null>();
  const byId = new Map<string, Device | null>();
  for (const row of rows) {
    const key = deviceKey(row);
    byKey.set(key, byKey.has(key) || !validKey(row) ? null : row);
    if (row.device_id)
      byId.set(row.device_id, byId.has(row.device_id) ? null : row);
  }
  function unreliable(row: Device) {
    return (
      byKey.get(deviceKey(row)) !== row ||
      Boolean(row.device_id && byId.get(row.device_id) !== row)
    );
  }
  function resolve(choice?: Device, id?: string) {
    const row = choice
      ? byKey.get(deviceKey(choice))
      : id
        ? byId.get(id)
        : undefined;
    if (
      !row ||
      unreliable(row) ||
      (choice && choice.device_id !== row.device_id)
    )
      return;
    return row;
  }
  return { resolve, unreliable };
}

export default function DeviceRegistryPanel({
  igdFocus = "",
  deviceId = "",
  isolated = "",
  host,
  filters,
  updateFilters,
}: {
  igdFocus?: string;
  deviceId?: string;
  isolated?: string;
  host?: HTMLDivElement | null;
  filters: Filters;
  updateFilters: (value: Filters) => void;
}) {
  const { t, language } = useLocale();
  const api = useApi();
  const { list: reservations } = useReservations();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [refresh, setRefresh] = useState(0);
  const { search, filter } = filters;
  const panel = usePanelDialog(host === null);
  const registry = host !== undefined;
  const source = useRef<HTMLButtonElement | null>(null);
  const field = useRef<HTMLInputElement>(null);
  const previous = useRef(false);
  const destination = useRef<ClientSection | null>(null);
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

  const devices = snapshot?.devices ?? [];
  const { resolve, unreliable } = indexDevices(devices);
  const found = resolve(choice, deviceId);
  if (found && !choice) setChoice(found);
  const selected = found ?? choice;
  const selection = selected ? deviceKey(selected) : "";
  const stale =
    !found || readFailed || !!snapshot?.stale || !!snapshot?.truncated;
  const conflict = selected?.addresses.some((a) => a.confidence === "conflict");
  const inspecting = registry && panel.active;
  function focusSection(target: ClientSection) {
    const section = card.current?.querySelector<HTMLElement>("#" + target);
    section?.focus({ preventScroll: true });
    section?.scrollIntoView({ block: "start" });
  }
  function jump(target: ClientSection) {
    if (host) focusSection(target);
    else {
      destination.current = target;
      panel.dismiss();
    }
  }
  useEffect(() => {
    if (
      previous.current &&
      !inspecting &&
      !document.querySelector("dialog[open]")
    ) {
      if (destination.current) focusSection(destination.current);
      else if (source.current?.isConnected) source.current.focus();
      else field.current?.focus();
    } else if (selection && (!registry || (deviceId && !inspecting))) {
      card.current?.focus();
    }
    if (!inspecting) destination.current = null;
    previous.current = inspecting;
  }, [selection, registry, deviceId, inspecting]);

  function choose(device: Device, button: HTMLButtonElement) {
    if (saving || unreliable(device)) return;
    const show = () => {
      source.current = button;
      setChoice(device);
      if (registry && !panel.active) panel.open(button);
    };
    if (selection === deviceKey(device) && found) show();
    else switchItem("device", show);
  }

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
    <section
      className="static-wan-form"
      id="device-registry"
      tabIndex={registry ? -1 : undefined}
      data-registry={registry || undefined}
      aria-label={t("Device registry")}
    >
      <h3>{t("Device registry")}</h3>
      {(choice || deviceId) && snapshot && !found && (
        <p role="alert">
          {t("The router no longer has this device in the registry.")}
        </p>
      )}
      <div className="static-wan-fields registry-filters">
        <label className="static-wan-field">
          {t("Search devices")}
          <input
            type="search"
            autoComplete="off"
            ref={field}
            value={search}
            onChange={(event) =>
              updateFilters({ filter, search: event.target.value })
            }
          />
        </label>
        <label className="static-wan-field">
          {t("Device presence")}
          <select
            value={filter}
            onChange={(event) =>
              updateFilters({ search, filter: event.target.value })
            }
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
      {registry && snapshot && (
        <p className="registry-count" role="status">
          {t("Rows shown: {visible} of {total}", {
            visible: rows?.length ?? 0,
            total: devices.length,
          })}
        </p>
      )}
      {devices.some(unreliable) && (
        <p role="alert">
          {t("Check the client identity. Editing ambiguous rows is disabled.")}
        </p>
      )}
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
          <table className="ui-table" aria-label={t("Device registry")}>
            <thead>
              <tr>
                <th scope="col">{t("Device")}</th>
                {registry && <th scope="col">{t("Network zone")}</th>}
                <th scope="col">{t("IP address")}</th>
                <th scope="col">{t("Device presence")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((device, index) => (
                <tr
                  key={
                    unreliable(device) ? "invalid:" + index : deviceKey(device)
                  }
                  data-selected={(registry && found === device) || undefined}
                  onClick={(event) => {
                    if (
                      !registry ||
                      (event.target as Element).closest("button") ||
                      window.getSelection()?.toString()
                    )
                      return;
                    const button = event.currentTarget.querySelector("button");
                    if (button) choose(device, button);
                  }}
                >
                  <td data-label={t("Device")}>
                    <button
                      type="button"
                      disabled={saving || unreliable(device)}
                      aria-expanded={deviceKey(device) === selection}
                      aria-controls={
                        deviceKey(device) === selection
                          ? "selected-device"
                          : undefined
                      }
                      aria-haspopup={host === null ? "dialog" : undefined}
                      onClick={(event) => choose(device, event.currentTarget)}
                    >
                      {device.name || device.mac}
                    </button>
                    {registry && device.name && <small>{device.mac}</small>}
                  </td>
                  {registry && (
                    <td data-label={t("Network zone")}>{device.zone}</td>
                  )}
                  <td data-label={t("IP address")}>
                    {device.addresses.map((address) => address.ip).join(", ") ||
                      "—"}
                    {registry &&
                      device.addresses.some(
                        (a) => a.confidence === "conflict",
                      ) && (
                        <small className="binding-warning">
                          {t("Conflicting bindings")}
                        </small>
                      )}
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
          key={selection + ":" + (selected.device_id ?? "")}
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
          <RegistryProfile
            host={host}
            panel={panel}
            jump={jump}
            device={selected}
            stale={stale}
            missing={!found}
          >
            <DeviceProfileEditor
              key={"profile:" + selection}
              current={stale ? undefined : found}
              onBusy={setSaving}
              readBack={async () => {
                const result = await read(undefined, true);
                if (result && !result.stale && !result.truncated)
                  return indexDevices(result.devices).resolve(selected);
              }}
            />
          </RegistryProfile>

          <DeviceReservationForm
            key={reservations?.zone + "/" + deviceKey(selected)}
            zone={selected.zone}
            mac={selected.mac}
            unavailable={stale || !!conflict}
            observedAddresses={
              stale
                ? []
                : confirmedAddresses(selected).filter((ip) => !ip.includes(":"))
            }
          />
          <DeviceActions
            key={deviceKey(selected) + ":" + (refresh + profileVersion)}
            device={selected}
            stale={stale || !!conflict}
          />
          {!stale && !conflict && (
            <DevicePaths
              key={deviceKey(selected)}
              device={deviceKey(selected)}
            />
          )}
        </section>
      )}
      <IGDPanel devices focus={igdFocus} />
      <IsolatedClients initial={isolated} />
    </section>
  );
}
