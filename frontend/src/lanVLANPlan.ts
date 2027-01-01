import { planSubnet } from "./lanSubnet";

export type Segment = {
  vid: number;
  role: "guest" | "iot";
  address: string;
  pool_start: string;
  pool_end: string;
};
export type Port<T = number[]> = { name: string; pvid: number; tagged: T };
export type VLANPlan<T = number[]> = { segments: Segment[]; ports: Port<T>[] };

export function defaultSegment(vid: number, role: Segment["role"]): Segment {
  const subnet = 20 + vid;
  return {
    vid,
    role,
    address: `192.168.${subnet}.1/24`,
    pool_start: `192.168.${subnet}.100`,
    pool_end: `192.168.${subnet}.199`,
  };
}

export function newVLANPlan(members: string[]): VLANPlan {
  return {
    segments: [defaultSegment(10, "guest")],
    ports: members.map((name) => ({
      name,
      pvid: 1,
      tagged: [],
    })),
  };
}

export type TagInput = string | number[];
export type Bridge<T = number[]> = {
  members: string[];
  stp: boolean;
  vlan?: VLANPlan<T>;
};
export type BridgeIssue = { field: string; message: string };

export function parseTags(tags: TagInput) {
  if (typeof tags !== "string") return tags;
  if (!tags.trim()) return [];
  const ids = tags.split(",").map((id) => id.trim());
  if (ids.some((id) => !/^[1-9][0-9]{0,3}$/.test(id))) return null;
  return ids.map(Number);
}

export function portOwners(plan: VLANPlan<TagInput>, vid: number) {
  return plan.ports
    .filter(
      ({ pvid, tagged }) => pvid === vid || parseTags(tagged)?.includes(vid),
    )
    .map((p) => p.name);
}

// Keep incomplete comma-separated input in the editor only. The API accepts
// numeric tag arrays. Server preview checks the live roles, routes and zones.
export function checkBridge(
  bridge?: Bridge<TagInput>,
): { issue: BridgeIssue } | { value: Bridge | undefined } {
  if (!bridge) return { value: undefined };
  const { members, stp, vlan } = bridge;
  const issue = (field: string, message: string) => ({
    issue: { field, message },
  });
  if (members.includes("br-router-lan"))
    return issue(
      "members",
      "A bridge cannot be a member of itself. Remove the loop.",
    );
  if (
    !members.length ||
    members.length > 8 ||
    new Set(members).size !== members.length ||
    members.some((name) => !name || name === "lo")
  )
    return issue(
      "members",
      "Use one to eight distinct Ethernet ports. Keep WAN and management separate.",
    );
  if (!vlan) return { value: { members, stp } };
  if (vlan.segments.length < 1 || vlan.segments.length > 8)
    return issue("filter", "Add a VLAN or turn off VLAN filtering.");
  const ids = new Set([1]);
  for (const [i, s] of vlan.segments.entries()) {
    const field = "vlan-" + i + "-";
    if (!Number.isInteger(s.vid) || s.vid < 2 || s.vid > 4094 || ids.has(s.vid))
      return issue(
        field + "vid",
        "Use a unique VLAN ID from 2 to 4094. VLAN 1 is reserved for LAN.",
      );
    ids.add(s.vid);
    const [gateway, mask, ...rest] = s.address.split("/");
    if (
      !mask ||
      rest.length ||
      !/^\d+$/.test(mask) ||
      s.address.trim() !== s.address
    )
      return issue(
        field + "address",
        "Enter a usable IPv4 address and prefix.",
      );
    const network = planSubnet({
      gateway,
      mask,
      pool_start: s.pool_start,
      pool_end: s.pool_end,
    });
    if ("issue" in network) {
      const { field: key, message } = network.issue;
      return issue(
        field + (key === "gateway" || key === "mask" ? "address" : key),
        message,
      );
    }
  }
  const ports: Port[] = [];
  const used = new Set<number>();
  if (
    vlan.ports.length !== members.length ||
    members.some((name) => !vlan.ports.some((p) => p.name === name))
  )
    return issue(
      "filter",
      "Confirm the bridge and firewall zones before applying VLANs.",
    );
  for (const [i, p] of vlan.ports.entries()) {
    const { name, pvid } = p;
    const tagged = parseTags(p.tagged);
    if (pvid !== 0 && !ids.has(pvid))
      return issue(
        "pvid-" + i,
        "Use a configured VID, 1 for LAN or 0 for tagged only.",
      );
    if (
      !tagged ||
      (!pvid && !tagged.length) ||
      tagged.some((id) => id === 1 || id === pvid || !ids.has(id)) ||
      new Set(tagged).size !== tagged.length
    )
      return issue(
        "tags-" + i,
        "List unique configured tags. Exclude VLAN 1 and the PVID. A tagged-only port needs a tag.",
      );
    if (pvid) used.add(pvid);
    for (const id of tagged) used.add(id);
    ports.push({ name, pvid, tagged });
  }
  if (!used.has(1))
    return issue("pvid-0", "Keep at least one untagged LAN port with PVID 1.");
  if (used.size !== ids.size)
    return issue("tags-0", "Assign every segment to a port before previewing.");
  return { value: { members, stp, vlan: { segments: vlan.segments, ports } } };
}
