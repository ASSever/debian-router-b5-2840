import { useCallback, useState } from "react";
import { usePanelRead } from "./usePanelRead";
import { wanProtocols, type WanProfile } from "./wanProfile";

export const lineEndpoint = "/api/network/wan/line";

export type LineSettings = {
  vlan_id: number;
  priority: number;
  mtu: number;
  mac: string;
};

export type LineStatus = {
  revision: number;
  protocol: WanProfile["protocol"];
  can_apply: boolean;
  config: LineSettings;
  interface: string;
};

export function validMAC(mac: string) {
  if (!mac) return true;
  if (
    !/^(?:[\da-f]{2}([:-])(?:[\da-f]{2}\1){4}[\da-f]{2}|[\da-f]{4}\.[\da-f]{4}\.[\da-f]{4})$/i.test(
      mac,
    )
  )
    return false;
  return !(parseInt(mac.slice(0, 2), 16) & 1) && /[1-9a-f]/i.test(mac);
}

function isLine(value: LineStatus) {
  const c = value?.config;
  return (
    c &&
    typeof value.interface === "string" &&
    value.interface.length > 0 &&
    typeof value.can_apply === "boolean" &&
    typeof value.protocol === "string" &&
    Object.hasOwn(wanProtocols, value.protocol) &&
    Number.isSafeInteger(value.revision) &&
    value.revision >= 0 &&
    Number.isInteger(c.vlan_id) &&
    c.vlan_id >= 0 &&
    c.vlan_id <= 4094 &&
    Number.isInteger(c.priority) &&
    c.priority >= 0 &&
    c.priority <= (c.vlan_id ? 7 : 0) &&
    Number.isInteger(c.mtu) &&
    (c.mtu === 0 || (c.mtu >= 1280 && c.mtu <= 1500)) &&
    typeof c.mac === "string" &&
    validMAC(c.mac)
  );
}

// Both forms must refer to the same physical line and profile generation.
export function useWANLine(profile: WanProfile | null) {
  const [snapshot, setSnapshot] = useState<LineStatus>();
  const receive = useCallback((value: LineStatus) => {
    if (!isLine(value)) throw new Error("Invalid WAN line");
    setSnapshot(value);
  }, []);
  const read = usePanelRead(lineEndpoint, receive, {
    revision:
      profile &&
      [profile.revision, profile.protocol, profile.physical_device].join("/"),
    paused: !profile,
  });
  const current =
    !read.loading &&
    !read.error &&
    snapshot?.revision === profile?.revision &&
    snapshot?.protocol === profile?.protocol
      ? snapshot
      : undefined;
  return { read, current, snapshot: read.denied ? undefined : snapshot };
}

// The MTU reported for an active PPP session already excludes the PPPoE header.
export function pppLimit(line: LineStatus, profile: WanProfile) {
  const ethernet =
    line.config.mtu || (profile.protocol !== "pppoe" && profile.mtu) || 1500;
  return Math.min(1492, ethernet - 8);
}
