import { useContext } from "react";
import { useLocale } from "./locale";
import { confirmedAddresses, DeviceOriginContext } from "./deviceOriginContext";
import type { Draft } from "./FirewallRulesPanel";
import "./ruleBook.css";

function range(start: number, last?: number) {
  if (!start) return "—";
  return last && last !== start ? start + "–" + last : String(start);
}

export default function RuleBook({
  draft,
  active,
  select,
  editable,
}: {
  draft: Draft;
  active: string;
  select: (key: string) => void;
  editable: boolean;
}) {
  const { t } = useLocale();
  const client = useContext(DeviceOriginContext);
  const ips = client ? confirmedAddresses(client) : [];
  const state = (on: boolean) => (on ? t("Enabled") : t("Disabled"));
  const action = (a: string) => (a === "allow" ? t("Allow") : t("Block"));
  const count = (s: string) => s.trim().split(/\s+/).filter(Boolean).length;
  const rows = [
    {
      key: "acl",
      name: t("WAN source address lists"),
      source: "WAN",
      target: t("Port forwarding"),
      effect: t("Allow {allow} · Block {block}", {
        allow: count(draft.allow),
        block: count(draft.block),
      }),
      match: false,
    },
    ...draft.forwards.map((f, i) => ({
      key: "forward-" + i,
      name: t("Port forward") + " " + (i + 1),
      source: [f.protocol.toUpperCase(), range(f.wan_port, f.wan_end), f.name]
        .filter(Boolean)
        .join(" · "),
      target:
        (f.lan_address.trim() || "—") +
        " / " +
        range(
          f.lan_port,
          f.wan_end && f.lan_port && f.wan_port
            ? f.lan_port + f.wan_end - f.wan_port
            : undefined,
        ),
      effect: state(f.enabled !== false),
      match: ips.includes(f.lan_address.trim()),
    })),
    ...draft.policy.map((r, i) => ({
      key: "policy-" + i,
      name: t("Rule priority {number}", { number: i + 1 }),
      source: [r.source_zone, r.source_mac, r.source_cidr]
        .filter(Boolean)
        .join(" · "),
      target: [
        r.destination_zone,
        r.destination_cidr,
        r.family.toUpperCase(),
        r.protocol === "any" ? t("Any protocol") : r.protocol.toUpperCase(),
        r.first_port ? range(r.first_port, r.last_port) : "",
      ]
        .filter(Boolean)
        .join(" · "),
      effect: [
        state(r.enabled),
        r.action === "allow" ? t("Allow") : t("Drop"),
      ].join(" · "),
      match:
        r.source_zone === "lan" &&
        !!client &&
        r.source_mac?.toLowerCase() === client.mac.toLowerCase(),
    })),
    ...draft.devices.map((d, i) => ({
      key: "device-" + i,
      name: t("Device") + " " + (i + 1),
      source: d.zone + " · " + (d.mac || "—"),
      target: t("Internet access"),
      effect: d.schedule
        ? action(d.action) + " · " + t("During scheduled hours")
        : action(d.action),
      match:
        d.zone === "lan" &&
        !!client &&
        d.mac.toLowerCase() === client.mac.toLowerCase(),
    })),
  ];
  const labels = [t("Source"), t("Destination"), t("Action")];
  return (
    <table className="rule-book">
      <caption>
        {t("Firewall rules")} · {rows.length}
      </caption>
      <thead>
        <tr>
          <th scope="col">{t("Rule")}</th>
          {labels.map((label) => (
            <th scope="col" key={label}>
              {label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key} data-active={row.key === active}>
            <th scope="row">
              <button
                type="button"
                className="refresh-button"
                data-rule={row.key}
                aria-current={row.key === active ? "true" : undefined}
                disabled={
                  !editable &&
                  (row.key.startsWith("policy-") ||
                    row.key.startsWith("device-"))
                }
                onClick={() => select(row.key)}
              >
                {row.name}
              </button>
              {row.match && <small>{t("Selected client")}</small>}
            </th>
            {[row.source, row.target, row.effect].map((value, i) => (
              <td key={labels[i]}>
                <span aria-hidden="true">{labels[i]}</span>
                <bdi>{value}</bdi>
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
