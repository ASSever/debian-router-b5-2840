import { useLocale } from "./locale";

export type SparePort = { device: string; device_id: string };
export type BackupConfig = SparePort & { address: string; gateway: string };
export type BackupObservation = {
  active: "primary" | "backup" | "offline";
  primary: string;
  secondary: string;
  recovery: number;
};
const paths = {
  primary: "Primary WAN",
  backup: "Backup WAN",
  offline: "Client Internet access blocked",
};
const checks: Record<string, string> = {
  ok: "Healthy path",
  link: "No carrier",
  dns: "DNS check failed",
  dhcp: "DHCP or route unavailable",
  missing: "Port unavailable",
  address: "Address missing",
};

export function BackupInfo({
  ports,
  configured,
  status,
  refresh,
  disabled,
}: {
  ports: SparePort[];
  configured?: BackupConfig;
  status?: BackupObservation;
  refresh: () => void;
  disabled: boolean;
}) {
  const { t } = useLocale();
  return (
    <section id="backup-observation" tabIndex={-1} aria-busy={disabled}>
      <h5>{t("WAN failover")}</h5>
      <p>{t("Ethernet and USB Ethernet only. Modems are not supported.")}</p>
      {!configured && !ports.length && (
        <p>
          {t(
            "No spare Ethernet port detected. Only unused ports that are down and unmanaged can be selected.",
          )}
        </p>
      )}
      {configured &&
        (status ? (
          <div role="status">
            <strong>{t(paths[status.active])}</strong>
            <p>
              {t("Primary WAN")} · {t(checks[status.primary] ?? "Unknown")} ·{" "}
              {t("Recovery checks")} {status.recovery}/3
            </p>
            <p>
              {t("Backup WAN")} · {configured.device} ·{" "}
              {t(checks[status.secondary] ?? "Unknown")}
            </p>
          </div>
        ) : (
          <p role="alert">{t("Could not verify the active WAN path.")}</p>
        ))}
      <button
        type="button"
        className="refresh-button"
        disabled={disabled}
        onClick={refresh}
      >
        {t("Refresh WAN paths")}
      </button>
    </section>
  );
}

export default function BackupFields({
  ports,
  value,
  original,
  change,
}: {
  ports: SparePort[];
  value?: BackupConfig;
  original?: BackupConfig;
  change: (next?: BackupConfig) => void;
}) {
  const { t } = useLocale();
  const missing =
    value &&
    !ports.some(
      (p) => p.device === value.device && p.device_id === value.device_id,
    );
  return (
    <>
      <legend>{t("Backup WAN")}</legend>
      <p>
        {t(
          "Requires primary Ethernet DHCPv4, automatic LAN DNS and a separate static IPv4 network. Remove routed IPv6, static routes and routing policies first.",
        )}
      </p>
      <p>
        {t(
          "Clients switch after a failed check and return after three successful checks. Both paths down blocks client Internet access. Existing sessions may break.",
        )}
      </p>
      {original && (
        <p>
          {t(
            "To change the port or address, disable failover and confirm the restored port first.",
          )}
        </p>
      )}
      <label className="static-wan-field">
        {t("Spare Ethernet port")}
        <select
          value={missing ? "#missing" : (value?.device ?? "")}
          onChange={(e) => {
            const port = ports.find((p) => p.device === e.target.value);
            change(
              port
                ? (original ?? { ...port, address: "", gateway: "" })
                : undefined,
            );
          }}
        >
          <option value="">{t("Failover disabled")}</option>
          {missing && (
            <option disabled value="#missing">
              {value.device} · {t("Port unavailable")}
            </option>
          )}
          {ports.map((port) => (
            <option key={port.device_id} value={port.device}>
              {port.device}
            </option>
          ))}
        </select>
      </label>
      {value && (
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("Backup IPv4 address / prefix")}
            <input
              readOnly={!!original}
              required
              maxLength={18}
              value={value.address}
              onChange={(e) => change({ ...value, address: e.target.value })}
            />
          </label>
          <label className="static-wan-field">
            {t("Backup gateway and DNS server")}
            <input
              readOnly={!!original}
              required
              maxLength={15}
              value={value.gateway}
              onChange={(e) => change({ ...value, gateway: e.target.value })}
            />
          </label>
        </div>
      )}
    </>
  );
}
