import FieldInput from "./FieldInput";
import { visibleInterval } from "./visibleInterval";
import { different, useUnsaved } from "./drafts";
import { useEffect, useRef, useState } from "react";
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
type Profile = Settings & {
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
const errorLabels: Record<string, string> = {
  invalid_device_profile: "Check the name, comment and offline threshold.",
  device_not_found: "The router no longer has this device in the registry.",
  device_revision_conflict:
    "The device profile changed. Open the updated profile before editing.",
  device_profile_limit: "The device registry has reached its profile limit.",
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
  const [draft, setDraft] = useState<Profile>();
  const [original, setOriginal] = useState<Profile>();
  const form = useRef<HTMLFormElement>(null);
  const [saving, setSaving] = useState(false);
  const [readFailed, setReadFailed] = useState(false);
  const [saveError, setSaveError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    let sequence = 0;
    async function read() {
      const version = ++sequence;
      try {
        const response = await api(endpoint, {
          signal: controller.signal,
          timeoutMs: 5_000,
        });
        if (!response.ok) throw new Error("Cannot read device registry");
        const data: Snapshot = await response.json();
        if (version === sequence && !controller.signal.aborted) {
          setSnapshot(data);
          setReadFailed(false);
        }
      } catch {
        if (version === sequence && !controller.signal.aborted)
          setReadFailed(true);
      }
    }
    void read();
    const stop = visibleInterval(() => void read(), 15_000);
    return () => {
      controller.abort();
      stop();
    };
  }, [api, refresh, reservations]);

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

  const switchItem = useUnsaved(
    !!draft && different(draft, original),
    "device",
    saving ? undefined : save,
  );
  async function save() {
    if (
      !found ||
      readFailed ||
      !draft ||
      saving ||
      !form.current?.checkValidity()
    )
      return false;
    setSaving(true);
    setSaveError("");
    try {
      const response = await api(endpoint, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draft),
        timeoutMs: 5_000,
      });
      if (!response.ok) {
        const { error } = await response.json();
        setSaveError(
          errorLabels[error as string] ?? "Could not save the device profile.",
        );
        if (error === "device_revision_conflict")
          setRefresh((value) => value + 1);
        return false;
      }
      const updated: Profile = await response.json();
      if (
        deviceKey(updated) !== deviceKey(draft) ||
        updated.revision !== draft.revision + 1 ||
        updated.name !== draft.name.trim() ||
        updated.comment !== draft.comment.trim() ||
        updated.offline_after_minutes !== draft.offline_after_minutes
      )
        throw new Error("Unexpected device profile response");
      setSnapshot(
        (current) =>
          current && {
            ...current,
            devices: current.devices.map((device) =>
              deviceKey(device) === deviceKey(updated)
                ? { ...device, ...updated }
                : device,
            ),
          },
      );
      setDraft(undefined);
      setRefresh((value) => value + 1);
      return true;
    } catch {
      setSaveError("Could not save the device profile.");
      return false;
    } finally {
      setSaving(false);
    }
  }

  function edit(device: Device) {
    const { zone, mac, name, comment, revision, offline_after_minutes } =
      device;
    const fields = {
      zone,
      mac,
      name,
      comment,
      revision,
      offline_after_minutes,
    };
    setOriginal(fields);
    setDraft(fields);
    setSaveError("");
  }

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
                          setDraft(undefined);
                          setSaveError("");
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
            refresh={refresh}
            stale={stale}
          />
          {draft ? (
            <form
              ref={form}
              onSubmit={(event) => {
                event.preventDefault();
                void save();
              }}
              className="static-wan-fields"
            >
              <label className="static-wan-field">
                {t("Device name")}
                <input
                  maxLength={64}
                  disabled={saving}
                  value={draft.name}
                  onChange={(event) =>
                    setDraft({ ...draft, name: event.target.value })
                  }
                />
              </label>
              <label className="static-wan-field">
                {t("Device comment")}
                <input
                  maxLength={512}
                  disabled={saving}
                  value={draft.comment}
                  onChange={(event) =>
                    setDraft({ ...draft, comment: event.target.value })
                  }
                />
              </label>
              <label className="static-wan-field">
                {t("Offline threshold in minutes (0 disables estimates)")}
                <FieldInput
                  type="number"
                  min={0}
                  max={10080}
                  step={1}
                  required
                  disabled={saving}
                  value={draft.offline_after_minutes}
                  onChange={(event) =>
                    setDraft({
                      ...draft,
                      offline_after_minutes: Number(event.target.value),
                    })
                  }
                />
              </label>
              <button type="submit" disabled={!found || readFailed || saving}>
                {t("Save device profile")}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => {
                  setDraft(undefined);
                  setSaveError("");
                }}
              >
                {t("Cancel")}
              </button>
              {saveError && <p role="alert">{t(saveError)}</p>}
            </form>
          ) : (
            <button
              type="button"
              disabled={!found || readFailed}
              onClick={() => edit(selected)}
            >
              {t("Edit device profile")}
            </button>
          )}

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
            key={deviceKey(selected) + ":" + refresh}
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
