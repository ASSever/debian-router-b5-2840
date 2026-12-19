import type { Port, VLANPlan } from "./lanVLANPlan";

export type APPort = Omit<Port, "tagged"> & {
  tagged: number[] | null;
  forwarding: boolean;
  ready: boolean;
};

export type RouterPlan = {
  managed: boolean;
  config: {
    address: string;
    pool_start: string;
    pool_end: string;
    dhcp?: { enabled: boolean; gateway?: string; dns?: string[] };
    bridge?: { vlan?: VLANPlan };
  };
  external_ap_ports?: APPort[];
};

export function matchesPort(
  port: APPort,
  mode: string,
  pvid: string,
  tagged: string,
) {
  const want = port.tagged ?? [];
  if (mode !== (want.length ? "trunk" : "access") || pvid !== String(port.pvid))
    return false;
  if (!want.length) return !tagged.trim();
  const parts = tagged.split(",").map((x) => x.trim());
  if (
    parts.length !== want.length ||
    parts.some((x) => !/^[1-9][0-9]{0,3}$/.test(x))
  )
    return false;
  const ids = new Set(parts.map(Number));
  return (
    ids.size === want.length &&
    want.every((id) => id >= 2 && id <= 4094 && id !== port.pvid && ids.has(id))
  );
}

export function portNetworks({ config }: RouterPlan, port: APPort) {
  const vlan = config.bridge?.vlan;
  const ids = vlan
    ? [...(port.pvid ? [port.pvid] : []), ...(port.tagged ?? [])]
    : [1];
  return ids.map((id) => {
    const segment = vlan?.segments.find((s) => s.vid === id);
    if (id !== 1 && !segment) throw new Error("Missing VLAN");
    const row = segment ?? config;
    const gateway = row.address.split("/")[0];
    const dhcp = segment ? undefined : config.dhcp;
    return {
      zone: segment ? "vlan-" + id : "lan",
      role: segment?.role,
      tagged: !!vlan && port.pvid !== id,
      vid: vlan ? id : null,
      address: row.address,
      pool:
        dhcp?.enabled === false ? null : row.pool_start + " – " + row.pool_end,
      gateway: dhcp?.gateway || gateway,
      dns: dhcp?.dns?.length ? dhcp.dns.join(", ") : gateway,
    };
  });
}
