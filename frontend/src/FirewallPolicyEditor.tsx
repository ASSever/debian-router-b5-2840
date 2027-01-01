import { useLocale } from "./locale";

export type PolicyRule = {
  source_zone: string;
  destination_zone: string;
  family: "ipv4" | "ipv6";
  source_cidr: string;
  destination_cidr: string;
  source_mac: string;
  protocol: "any" | "tcp" | "udp" | "icmp";
  first_port: number;
  last_port: number;
  action: "allow" | "drop";
  enabled: boolean;
  comment: string;
};

export type PolicyWarning = {
  rule: number;
  earlier: number;
  kind: "shadowed" | "conflict";
};

const newRule: PolicyRule = {
  source_zone: "lan",
  destination_zone: "wan",
  family: "ipv4",
  source_cidr: "",
  destination_cidr: "",
  source_mac: "",
  protocol: "any",
  first_port: 0,
  last_port: 0,
  action: "drop",
  enabled: false,
  comment: "",
};

export function FirewallPolicyEditor({
  rules,
  zones,
  disabled,
  ipv6Routed,
  warnings,
  counter,
  active,
  onChange,
}: {
  active?: string;
  rules: PolicyRule[];
  zones: string[];
  disabled: boolean;
  ipv6Routed: boolean;
  warnings: PolicyWarning[];
  counter(position: number): React.ReactNode;
  onChange(value: PolicyRule[]): void;
}) {
  const { t } = useLocale();
  const zoneLabel = (zone: string) =>
    zone.startsWith("vlan-") ? `VLAN ${zone.slice(5)}` : zone.toUpperCase();

  return (
    <section aria-label={t("Inter-zone and outbound rules")}>
      <h4>{t("Inter-zone and outbound rules")}</h4>
      <p>{t("The first enabled match wins for new forwarded connections.")}</p>
      <p>
        {t(
          "Without a matching rule, LAN and VLAN clients can reach WAN. Inter-zone traffic is denied. Router access, WAN ingress and existing port forwards follow their own policies.",
        )}
      </p>
      {!ipv6Routed && (
        <p>{t("IPv6 rules take effect when routed LAN IPv6 is configured.")}</p>
      )}
      {rules.map((rule, index) => {
        const edit = (value: Partial<PolicyRule>) =>
          onChange(
            rules.map((candidate, position) =>
              position === index ? { ...candidate, ...value } : candidate,
            ),
          );
        const move = (offset: number) => {
          const next = [...rules];
          next.splice(index, 1);
          next.splice(index + offset, 0, rule);
          onChange(next);
        };
        return (
          <fieldset
            disabled={disabled}
            key={index}
            tabIndex={-1}
            data-editor={"policy-" + index}
            hidden={active !== undefined && active !== "policy-" + index}
          >
            <legend>
              {t("Rule priority {number}", { number: index + 1 })}
            </legend>
            <div className="static-wan-fields">
              <label className="static-wan-field">
                {t("Address family")}
                <select
                  value={rule.family}
                  onChange={(event) =>
                    edit(
                      event.target.value === "ipv6"
                        ? {
                            family: "ipv6",
                            source_zone: "lan",
                            destination_zone: "wan",
                            source_cidr: "",
                            destination_cidr: "",
                          }
                        : {
                            family: "ipv4",
                            source_cidr: "",
                            destination_cidr: "",
                          },
                    )
                  }
                >
                  <option value="ipv4">IPv4</option>
                  <option value="ipv6">IPv6</option>
                </select>
              </label>
              <label className="static-wan-field">
                {t("Source zone")}
                <select
                  disabled={rule.family === "ipv6"}
                  value={rule.source_zone}
                  onChange={(event) => {
                    const source = event.target.value;
                    edit({
                      source_zone: source,
                      destination_zone:
                        source === rule.destination_zone
                          ? "wan"
                          : rule.destination_zone,
                    });
                  }}
                >
                  {zones
                    .filter((zone) => zone !== "wan")
                    .map((zone) => (
                      <option key={zone} value={zone}>
                        {zoneLabel(zone)}
                      </option>
                    ))}
                </select>
              </label>
              <label className="static-wan-field">
                {t("Destination zone")}
                <select
                  disabled={rule.family === "ipv6"}
                  value={rule.destination_zone}
                  onChange={(event) =>
                    edit({ destination_zone: event.target.value })
                  }
                >
                  {zones
                    .filter((zone) => zone !== rule.source_zone)
                    .map((zone) => (
                      <option key={zone} value={zone}>
                        {zoneLabel(zone)}
                      </option>
                    ))}
                </select>
              </label>
              {(
                [
                  ["source_cidr", "Source CIDR", 49],
                  ["destination_cidr", "Destination CIDR", 49],
                  ["source_mac", "Source device MAC address", 17],
                  ["comment", "Rule comment", 160],
                ] as const
              ).map(([field, label, maxLength]) => (
                <label key={field} className="static-wan-field">
                  {t(label)}
                  <input
                    value={rule[field]}
                    maxLength={maxLength}
                    onChange={(event) => edit({ [field]: event.target.value })}
                  />
                </label>
              ))}
              <label className="static-wan-field">
                {t("Protocol")}
                <select
                  value={rule.protocol}
                  onChange={(event) => {
                    const protocol = event.target
                      .value as PolicyRule["protocol"];
                    edit({ protocol, first_port: 0, last_port: 0 });
                  }}
                >
                  <option value="any">{t("Any protocol")}</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="icmp">ICMP</option>
                </select>
              </label>
              {(rule.protocol === "tcp" || rule.protocol === "udp") &&
                (
                  [
                    ["first_port", "First destination port"],
                    ["last_port", "Last destination port"],
                  ] as const
                ).map(([field, label]) => (
                  <label key={field} className="static-wan-field">
                    {t(label)}
                    <input
                      type="number"
                      min={field === "last_port" ? rule.first_port || 1 : 1}
                      max={65535}
                      required
                      value={rule[field] || ""}
                      onChange={(event) =>
                        edit({ [field]: Number(event.target.value) })
                      }
                    />
                  </label>
                ))}
              <label className="static-wan-field">
                {t("Action")}
                <select
                  value={rule.action}
                  onChange={(event) =>
                    edit({
                      action: event.target.value === "allow" ? "allow" : "drop",
                    })
                  }
                >
                  <option value="allow">{t("Allow")}</option>
                  <option value="drop">{t("Drop")}</option>
                </select>
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={rule.enabled}
                  onChange={(event) => edit({ enabled: event.target.checked })}
                />
                {t("Rule enabled")}
              </label>
            </div>
            {warnings
              .filter((warning) => warning.rule === index + 1)
              .map((warning) => (
                <p key={warning.kind}>
                  {t(
                    warning.kind === "shadowed"
                      ? "Shadowed by rule {number}."
                      : "Conflicts with rule {number}.",
                    { number: warning.earlier },
                  )}
                </p>
              ))}
            <div className="static-wan-actions">
              {counter(index + 1)}
              <button
                type="button"
                disabled={index === 0}
                onClick={() => move(-1)}
              >
                {t("Move up")}
              </button>
              <button
                type="button"
                disabled={index === rules.length - 1}
                onClick={() => move(1)}
              >
                {t("Move down")}
              </button>
              <button
                type="button"
                className="danger-button"
                onClick={() =>
                  onChange(rules.filter((_, position) => position !== index))
                }
              >
                {t("Remove")}
              </button>
            </div>
          </fieldset>
        );
      })}
      <button
        type="button"
        className="refresh-button"
        disabled={disabled || rules.length >= 32}
        onClick={() => onChange([...rules, { ...newRule }])}
      >
        {t("Add inter-zone rule")}
      </button>
    </section>
  );
}
