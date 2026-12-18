import { useLocale } from "./locale";

export type IPv6Observation = {
  wan: string;
  segments?: {
    device: string;
    subnet_id: number;
    prefix?: string;
    local?: string;
    ready: boolean;
  }[];
  wan_addresses: string[] | null;
  wan_defaults: string[] | null;
  lan_defaults: string[] | null;
  lan_prefixes: string[] | null;
  delegation:
    "not_requested" | "unknown" | "waiting" | "delegated" | "deprecated";
  lease?: {
    prefix: string;
    preferred_seconds: number | null;
    valid_seconds: number | null;
  };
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
  const states = {
    not_requested: "Not requested by B5",
    unknown: "Unknown",
    waiting: "Waiting for a usable prefix",
    delegated: "Delegated",
    deprecated: "Deprecated prefix",
  };
  const lifetime = (seconds: number | null) =>
    seconds === null ? t("Unlimited") : String(seconds);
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
      t(states[data.delegation] ?? "Unknown"),
    ],
    ...(data.lease
      ? [
          [t("Delegated prefix"), data.lease.prefix],
          [
            t("Preferred / valid lifetime (s)"),
            lifetime(data.lease.preferred_seconds) +
              " / " +
              lifetime(data.lease.valid_seconds),
          ],
        ]
      : []),
    [t("Observed LAN prefixes"), list(data.lan_prefixes, "No LAN prefix")],
    ...(data.segments ?? []).map((s) => [
      s.device + " · ID " + s.subnet_id,
      [
        s.ready
          ? (s.prefix ?? t("No delegated /64"))
          : t("Unconfirmed segment"),
        s.local,
      ]
        .filter(Boolean)
        .join(" · "),
    ]),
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
            data.delegation !== "not_requested"
              ? active
                ? "Automatic IPv6 path detected."
                : "Automatic IPv6 path is unconfirmed."
              : active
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
