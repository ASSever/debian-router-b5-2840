import { useState } from "react";
import { useLocale } from "./locale";

import {
  defaultSegment,
  type Segment,
  type Port,
  type VLANPlan,
} from "./lanVLANPlan";

function TaggedVLANs({
  value,
  change,
}: {
  value: number[];
  change: (ids: number[]) => void;
}) {
  const { t } = useLocale();
  const [text, setText] = useState(value.join(","));
  return (
    <label className="static-wan-field">
      {t("Tagged VLAN IDs, separated by commas")}
      <input
        value={text}
        onChange={(event) => {
          const draft = event.target.value;
          setText(draft);
          change(
            draft
              .split(",")
              .filter((id) => id.trim())
              .map(Number),
          );
        }}
      />
    </label>
  );
}

export default function LANVLANFields({
  plan,
  change,
}: {
  plan: VLANPlan;
  change: (plan: VLANPlan) => void;
}) {
  const { t } = useLocale();
  function updateSegment(index: number, patch: Partial<Segment>) {
    change({
      ...plan,
      segments: plan.segments.map((value, i) =>
        i === index ? { ...value, ...patch } : value,
      ),
    });
  }
  function updatePort(index: number, patch: Partial<Port>) {
    change({
      ...plan,
      ports: plan.ports.map((value, i) =>
        i === index ? { ...value, ...patch } : value,
      ),
    });
  }
  return (
    <>
      {plan.segments.map((segment, index) => (
        <fieldset key={index}>
          <legend>{t("Isolated VLAN")}</legend>
          <label className="static-wan-field">
            {t("VLAN ID")}
            <input
              type="number"
              min={2}
              max={4094}
              required
              value={segment.vid}
              onChange={(event) =>
                updateSegment(index, { vid: Number(event.target.value) })
              }
            />
          </label>
          <label className="static-wan-field">
            {t("Segment profile")}
            <select
              value={segment.role}
              onChange={(event) =>
                updateSegment(index, {
                  role: event.target.value as Segment["role"],
                })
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
                required
                value={segment[field]}
                onChange={(event) =>
                  updateSegment(index, { [field]: event.target.value })
                }
              />
            </label>
          ))}
          <button
            type="button"
            onClick={() =>
              change({
                ...plan,
                segments: plan.segments.filter((_, i) => i !== index),
              })
            }
          >
            {t("Remove VLAN")}
          </button>
        </fieldset>
      ))}
      <button
        type="button"
        disabled={plan.segments.length >= 8}
        onClick={() => {
          const vid = Array.from({ length: 10 }, (_, i) => 10 + i).find(
            (vid) => !plan.segments.some((segment) => segment.vid === vid),
          );
          if (vid !== undefined)
            change({
              ...plan,
              segments: [...plan.segments, defaultSegment(vid, "iot")],
            });
        }}
      >
        {t("Add VLAN")}
      </button>
      {plan.ports.map((port, index) => (
        <fieldset key={port.name}>
          <legend>{port.name}</legend>
          <label className="static-wan-field">
            {t("Untagged VLAN ID (0 for tagged only)")}
            <input
              type="number"
              min={0}
              max={4094}
              required
              value={port.pvid}
              onChange={(event) =>
                updatePort(index, { pvid: Number(event.target.value) })
              }
            />
          </label>
          <TaggedVLANs
            value={port.tagged}
            change={(tagged) => updatePort(index, { tagged })}
          />
        </fieldset>
      ))}
    </>
  );
}
