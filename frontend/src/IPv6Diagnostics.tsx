import { useLocale } from "./locale";

export type IPv6Observation = {
  wan: string;
  wan_addresses: string[] | null;
  wan_defaults: string[] | null;
  lan_defaults: string[] | null;
  lan_prefixes: string[] | null;
  delegation: "not_requested";
  policy_rule: boolean | null;
  forwarding: boolean | null;
  ra_profile: boolean | null;
  firewall_table: boolean | null;
};

export default function IPv6Diagnostics({
  data,
  active,
  configured,
}: {
  data: IPv6Observation;
  active: boolean;
  configured: boolean;
}) {
  const { t } = useLocale();
  function list(values: string[] | null, empty: string) {
    return values == null ? t("Unknown") : values.join(", ") || t(empty);
  }
  function presence(value: boolean | null) {
    return t(value == null ? "Unknown" : value ? "Present" : "Absent");
  }
  const rows = [
    [
      t("Physical WAN addresses") + " (" + data.wan + ")",
      list(data.wan_addresses, "No usable address"),
    ],
    [
      t("WAN default route (main)"),
      list(data.wan_defaults, "No default route"),
    ],
    [
      t("LAN default route (24226)"),
      list(data.lan_defaults, "No default route"),
    ],
    [t("LAN policy rule"), presence(data.policy_rule)],
    [
      t("Prefix delegation (DHCPv6-PD)"),
      t(
        data.delegation === "not_requested" ? "Not requested by B5" : "Unknown",
      ),
    ],
    [t("Observed LAN prefixes"), list(data.lan_prefixes, "No LAN prefix")],
    [t("LAN RA profile"), presence(data.ra_profile)],
    [
      t("IPv6 forwarding in the kernel"),
      t(
        data.forwarding == null
          ? "Unknown"
          : data.forwarding
            ? "Enabled"
            : "Disabled",
      ),
    ],
    [t("Project firewall table"), presence(data.firewall_table)],
  ];
  return (
    <>
      <dl className="dashboard-resources">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {configured && (
        <p>
          {t(
            active
              ? "Static IPv6 path matches the profile."
              : "Static IPv6 path is unconfirmed.",
          )}
        </p>
      )}
      <p>
        {t("Internet access and receipt of RA by clients are not tested here.")}
      </p>
    </>
  );
}
