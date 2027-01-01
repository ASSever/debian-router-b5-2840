import { useLocale } from "./locale";
import {
  defaultSegment,
  newVLANPlan,
  parseTags,
  portOwners,
  type Bridge,
  type BridgeIssue,
  type Segment,
  type Port,
  type VLANPlan,
  type TagInput,
} from "./lanVLANPlan";

type FieldProps = (field: string) => {
  id: string;
  "aria-invalid"?: boolean;
  "aria-describedby"?: string;
};

function FieldIssue({ issue }: { issue: BridgeIssue }) {
  const { t } = useLocale();
  return (
    <p id="lan-input-error" role="alert">
      {t(issue.message)}
    </p>
  );
}

function VLANFields({
  issue,
  plan,
  change,
  fieldProps,
}: {
  issue?: BridgeIssue;
  plan: VLANPlan<TagInput>;
  change: (next: VLANPlan<TagInput>) => void;
  fieldProps: FieldProps;
}) {
  const { t } = useLocale();
  function segmentAt(index: number, patch: Partial<Segment>) {
    change({
      ...plan,
      segments: plan.segments.map((v, i) =>
        i === index ? { ...v, ...patch } : v,
      ),
    });
  }
  function portAt(index: number, patch: Partial<Port<TagInput>>) {
    change({
      ...plan,
      ports: plan.ports.map((p, i) => (i === index ? { ...p, ...patch } : p)),
    });
  }
  function addSegment() {
    const vid = Array.from({ length: 10 }, (_, i) => 10 + i).find(
      (id) => !plan.segments.some((s) => s.vid === id),
    );
    if (vid !== undefined)
      change({
        ...plan,
        segments: [...plan.segments, defaultSegment(vid, "iot")],
      });
  }
  return (
    <>
      <p>
        {t(
          "Keep PVID 1 on a LAN port. Assign each isolated network to a port. A trunk carries multiple networks on one cable.",
        )}
      </p>
      <div className="lan-group-title">
        <h4>
          {t("Isolated VLAN")} · {plan.segments.length}/8
        </h4>
        <button
          type="button"
          className="refresh-button"
          disabled={plan.segments.length >= 8}
          onClick={addSegment}
        >
          {t("Add VLAN")}
        </button>
      </div>
      {plan.segments.map((s, i) => {
        const ports = portOwners(plan, s.vid);
        const prefix = "vlan-" + i + "-";
        return (
          <fieldset key={i} className="lan-vlan" data-segment={i}>
            <legend>VLAN {s.vid || "—"}</legend>
            {issue?.field.startsWith(prefix) && <FieldIssue issue={issue} />}
            <div className="static-wan-fields">
              <label className="static-wan-field">
                {t("VLAN ID")}
                <input
                  {...fieldProps(prefix + "vid")}
                  type="number"
                  min={2}
                  max={4094}
                  required
                  value={s.vid || ""}
                  onChange={(e) =>
                    segmentAt(i, { vid: Number(e.target.value) })
                  }
                />
              </label>
              <label className="static-wan-field">
                {t("Segment profile")}
                <select
                  value={s.role}
                  onChange={(e) =>
                    segmentAt(i, { role: e.target.value as Segment["role"] })
                  }
                >
                  <option value="guest">{t("Guest VLAN")}</option>
                  <option value="iot">{t("IoT VLAN")}</option>
                </select>
              </label>
              {(
                [
                  ["address", "Gateway IPv4 CIDR"],
                  ["pool_start", "DHCP pool start"],
                  ["pool_end", "DHCP pool end"],
                ] as const
              ).map(([field, label]) => (
                <label key={field} className="static-wan-field">
                  {t(label)}
                  <input
                    {...fieldProps(prefix + field)}
                    required
                    value={s[field]}
                    autoComplete="off"
                    onChange={(e) => segmentAt(i, { [field]: e.target.value })}
                  />
                </label>
              ))}
            </div>
            <div className="lan-group-title">
              <span>
                {ports.length
                  ? t("Clear port assignments before removal.") +
                    " " +
                    ports.join(", ")
                  : t("No assigned ports")}
              </span>
              <button
                type="button"
                className="danger-button"
                disabled={!!ports.length}
                onClick={() =>
                  change({
                    ...plan,
                    segments: plan.segments.filter((_, index) => index !== i),
                  })
                }
              >
                {t("Remove VLAN")}
              </button>
            </div>
          </fieldset>
        );
      })}
      <h4>{t("Port membership")}</h4>
      {plan.ports.map((p, i) => (
        <fieldset key={p.name} data-vlan-port={p.name}>
          <legend>{p.name}</legend>
          {issue &&
            (issue.field === "tags-" + i || issue.field === "pvid-" + i) && (
              <FieldIssue issue={issue} />
            )}
          <div className="static-wan-fields">
            <label className="static-wan-field">
              {t("Untagged VLAN ID (0 for tagged only)")}
              <input
                {...fieldProps("pvid-" + i)}
                type="number"
                required
                min={0}
                max={4094}
                value={p.pvid < 0 ? "" : p.pvid}
                onChange={(e) =>
                  portAt(i, {
                    pvid: e.target.value === "" ? -1 : Number(e.target.value),
                  })
                }
              />
            </label>
            <label className="static-wan-field">
              {t("Tagged VLAN IDs, separated by commas")}
              <input
                {...fieldProps("tags-" + i)}
                autoComplete="off"
                maxLength={64}
                value={Array.isArray(p.tagged) ? p.tagged.join(",") : p.tagged}
                onChange={(e) => {
                  const value = e.target.value;
                  const ids = parseTags(value);
                  portAt(i, {
                    tagged: ids && ids.join(",") === value ? ids : value,
                  });
                }}
              />
            </label>
          </div>
        </fieldset>
      ))}
    </>
  );
}

export default function LANBridgeFields({
  bridge,
  saved,
  device,
  ready,
  change,
  fieldProps,
  issue,
}: {
  bridge?: Bridge<TagInput>;
  saved?: Bridge;
  device: string;
  ready?: boolean;
  change: (next?: Bridge<TagInput>) => void;
  fieldProps: FieldProps;
  issue?: BridgeIssue;
}) {
  const { t } = useLocale();
  const confirmed =
    bridge &&
    saved &&
    bridge.members.length === saved.members.length &&
    bridge.members.every((name) => saved.members.includes(name));
  return (
    <>
      <legend>{t("LAN bridge")}</legend>
      <label>
        <input
          type="checkbox"
          checked={!!bridge}
          disabled={!!bridge?.vlan}
          onChange={(e) =>
            change(
              e.target.checked
                ? {
                    members: saved?.members ?? [device],
                    stp: saved?.stp ?? true,
                  }
                : undefined,
            )
          }
        />
        {t("Use a managed LAN bridge")}
      </label>
      {issue?.field === "members" && <FieldIssue issue={issue} />}
      {bridge && (
        <>
          <label className="static-wan-field">
            {t("Bridge Ethernet ports, separated by commas")}
            <input
              {...fieldProps("members")}
              autoComplete="off"
              required
              disabled={!!bridge.vlan}
              value={bridge.members.join(",")}
              onChange={(e) =>
                change({
                  ...bridge,
                  members: e.target.value.split(",").map((s) => s.trim()),
                })
              }
            />
          </label>
          <label>
            <input
              type="checkbox"
              checked={bridge.stp}
              onChange={(e) => change({ ...bridge, stp: e.target.checked })}
            />
            {t("Enable STP")}
          </label>
          <p className="lan-safety">
            {t(
              bridge.stp
                ? "Allow STP to start forwarding, then renew the lease and verify LAN access."
                : "STP is off. Check for loops before connecting more than one port.",
            )}
          </p>
          {!confirmed && (
            <p>
              {t(
                "Confirm the bridge and firewall zones before applying VLANs.",
              )}
            </p>
          )}
          {saved && (
            <>
              <label>
                <input
                  {...fieldProps("filter")}
                  type="checkbox"
                  checked={!!bridge.vlan}
                  disabled={!confirmed && !bridge.vlan}
                  onChange={(e) =>
                    change({
                      ...bridge,
                      vlan: e.target.checked
                        ? (saved.vlan ?? newVLANPlan(bridge.members))
                        : undefined,
                    })
                  }
                />
                {t("Configure isolated VLANs")}
              </label>
              {issue?.field === "filter" && <FieldIssue issue={issue} />}
              {saved.vlan && (
                <p>{t(ready ? "VLANs ready" : "VLANs not ready")}</p>
              )}
              {bridge.vlan && (
                <VLANFields
                  issue={issue}
                  plan={bridge.vlan}
                  change={(vlan) => change({ ...bridge, vlan })}
                  fieldProps={fieldProps}
                />
              )}
            </>
          )}
        </>
      )}
      {saved?.vlan && !bridge?.vlan && (
        <p role="alert">
          {t(
            "This draft removes all isolated VLANs. Check port assignments and dependencies.",
          )}
        </p>
      )}
    </>
  );
}

export function BridgeSummary({
  bridge,
  title,
}: {
  bridge?: Bridge;
  title: string;
}) {
  const { t } = useLocale();
  return (
    <div className="lan-bridge-summary">
      <strong>{t(title)}</strong>
      {bridge ? (
        <>
          <p>
            {bridge.members.join(", ")} ·{" "}
            {t(bridge.stp ? "STP enabled" : "STP disabled")}
          </p>
          {bridge.vlan && (
            <ul>
              {bridge.vlan.segments.map((s) => (
                <li key={s.vid}>
                  VLAN {s.vid} ·{" "}
                  {t(s.role === "guest" ? "Guest VLAN" : "IoT VLAN")} ·{" "}
                  {s.address} · DHCP {s.pool_start}–{s.pool_end}
                </li>
              ))}
              {bridge.vlan.ports.map((p) => (
                <li key={p.name}>
                  {p.name} · PVID {p.pvid || t("Tagged only")} · {t("Tagged")}{" "}
                  {p.tagged.join(", ") || "—"}
                </li>
              ))}
            </ul>
          )}
        </>
      ) : (
        <p>{t("Single LAN port")}</p>
      )}
    </div>
  );
}
