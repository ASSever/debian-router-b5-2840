import { useState, type ReactNode } from "react";
import type { Review, Row } from "./configurationFile";
import { useLocale } from "./locale";

// Only translate vocabulary supplied by the program. Paths, IDs and values
// are shown as plain text, even when they happen to match a message.
const labels: Record<string, string> = {
  change: "Change value",
  create: "Create item",
  delete: "Delete item",
  reorder: "Change order",
  system: "System",
  devices: "Devices",
  firewall: "Firewall",
  routing: "Routing",
  wan: "WAN",
  lan: "LAN",
  dns: "DNS",
  reservations: "DHCP reservations",
  vpn: "VPN",
  wifi: "Wi-Fi",
  proxy: "Proxy",
  zapret: "Zapret",
  sqm: "SQM",
  ddns: "DDNS",
  mqtt: "MQTT",
  monitoring: "Monitoring",
  failover: "Failover",
  recovery: "Recovery",
  panel: "Web panel",
  schedule: "Backup schedule",
  dependencies: "Private dependencies",
  units: "Services",
  removal: "Deletion",
  access: "Possible loss of access",
  connectivity: "Traffic may be interrupted",
  startup: "Startup change",
  new_address: "New sign-in address",
  ports: "Port mapping",
  credentials: "Credentials",
  provider: "Provider",
  recipient: "Backup recipient",
  certificate: "Certificate",
  uplink: "Uplink",
  clock: "Clock",
  export: "Export settings again",
  wan_route: "Check the WAN route",
  lan_login: "Sign in from LAN",
  lease_dns: "Check a lease and DNS",
  traffic: "Check permitted and blocked traffic",
  login: "Sign in again",
  service: "Check service status",
  archive: "Check the backup",
  policy: "Review credential policies",
  profiles: "Read the device profile again",
};

function Value({ value }: { value: unknown }) {
  const { t } = useLocale();
  if (value === undefined) return <span>{t("Not set")}</span>;
  return (
    <bdi dir="auto">
      {typeof value === "string"
        ? value || t("Empty string")
        : JSON.stringify(value)}
    </bdi>
  );
}

function Group({
  owner,
  rows,
  after,
  limit,
  expand,
}: {
  owner: string;
  rows: Row[];
  after: string;
  limit: number;
  expand: () => void;
}) {
  const { t } = useLocale();
  const label = (key: string) =>
    Object.hasOwn(labels, key) ? t(labels[key]) : key;
  return (
    <section className="settings-group">
      <h4>
        {label(owner)} · {rows.length}
      </h4>
      <ol>
        {rows.slice(0, limit).map((row) => (
          <li key={row.number} value={row.number} data-file-row="">
            <strong>{label(row.action)}</strong>
            {" · "}
            {row.path === "sections.services.system.hostname" && (
              <>{t("Device name")} · </>
            )}
            <code>{row.path}</code>
            <dl>
              <div>
                <dt>{t("Current value")}</dt>
                <dd>
                  <Value value={row.before} />
                </dd>
              </div>
              <div>
                <dt>{t(after)}</dt>
                <dd>
                  <Value value={row.after} />
                </dd>
              </div>
            </dl>
            {row.risk.length > 0 && (
              <p className="settings-risk">{row.risk.map(label).join(" · ")}</p>
            )}
            {row.requires.length > 0 && (
              <p>
                {t("Requires")} · {row.requires.map(label).join(", ")}
              </p>
            )}
            {row.restart.length > 0 && (
              <p>
                {t("Expected restarts")} · {row.restart.map(label).join(", ")}
              </p>
            )}
            <p>
              {t("Verify afterwards")} ·{" "}
              {row.check === "system"
                ? t("Read the system settings again")
                : label(row.check)}
            </p>
          </li>
        ))}
      </ol>
      {limit < rows.length && (
        <button type="button" className="refresh-button" onClick={expand}>
          {t("Show more changes")}
        </button>
      )}
    </section>
  );
}

export default function ConfigurationDiff({
  plan,
  after = "File value",
  children,
}: {
  plan: Review;
  after?: string;
  children?: ReactNode;
}) {
  const { t, number } = useLocale();
  const [limits, setLimits] = useState(new Map<string, number>());
  const groups = new Map<string, Row[]>();
  for (const row of plan.rows) {
    const items = groups.get(row.owner) ?? [];
    items.push(row);
    groups.set(row.owner, items);
  }
  const shown = (owner: string) => limits.get(owner) ?? 25;
  const remaining = Array.from(groups).reduce(
    (n, [owner, rows]) => n + Math.max(0, rows.length - shown(owner)),
    0,
  );
  return (
    <>
      <h3 role="status">
        {plan.rows.length === 0
          ? t("No differences found.")
          : t("Changes · {count}   Deletions · {deleted}", {
              count: number(plan.rows.length),
              deleted: number(plan.deletions),
            })}
      </h3>
      {plan.new_address && (
        <p className="settings-risk">
          {t("New sign-in address")} · <bdi>{plan.new_address}</bdi>
        </p>
      )}
      {Array.from(groups, ([owner, rows]) => (
        <Group
          key={owner}
          owner={owner}
          rows={rows}
          after={after}
          limit={shown(owner)}
          expand={() =>
            setLimits((old) => new Map(old).set(owner, shown(owner) + 25))
          }
        />
      ))}
      {children && remaining > 0 ? (
        <p role="status" className="settings-risk">
          {t("Expand the remaining changes before applying · {count}", {
            count: number(remaining),
          })}
        </p>
      ) : (
        children
      )}
    </>
  );
}
