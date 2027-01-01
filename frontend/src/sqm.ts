import type { Point } from "./Dashboard";
import { validMAC } from "./useWANLine";

export type Client = {
  mac: string;
  up_kbit: number;
  down_kbit: number;
  priority: string;
};
export type Profile = {
  clients?: Client[];
  mode: string;
  up_kbit: number;
  down_kbit: number;
  overhead: number;
};
export type Status = {
  device: string;
  lan?: string;
  clients_available: boolean;
  revision: string;
  available: boolean;
  active: boolean;
  profile?: Profile;
  cake: boolean;
  fq_codel: boolean;
  peak_cpu_percent: number | null;
};

function integer(value: number, min: number, max: number) {
  return Number.isInteger(value) && value >= min && value <= max;
}
export function clientMAC(mac: string) {
  return (
    typeof mac === "string" &&
    /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac) &&
    validMAC(mac)
  );
}
export function validProfile(p: Profile) {
  if (
    !p ||
    !["cake", "fq_codel"].includes(p.mode) ||
    !integer(p.up_kbit, 256, 2500000) ||
    !integer(p.down_kbit, 256, 2500000) ||
    !integer(p.overhead, 0, 128)
  )
    return false;
  const clients = p.clients;
  if (clients === undefined) return true;
  return (
    p.mode === "fq_codel" &&
    Array.isArray(clients) &&
    integer(clients.length, 1, 8) &&
    clients.every(
      (c) =>
        c &&
        clientMAC(c.mac) &&
        integer(c.up_kbit, 128, p.up_kbit) &&
        integer(c.down_kbit, 128, p.down_kbit) &&
        ["high", "normal", "low"].includes(c.priority),
    ) &&
    new Set(clients.map((c) => c.mac)).size === clients.length
  );
}

export function checkedStatus(value: Status) {
  if (
    !value ||
    typeof value.device !== "string" ||
    !value.device ||
    typeof value.revision !== "string" ||
    !/^[0-9a-f]{64}$/.test(value.revision) ||
    (value.lan !== undefined &&
      (typeof value.lan !== "string" ||
        !value.lan ||
        value.lan === value.device)) ||
    ![
      value.cake,
      value.fq_codel,
      value.available,
      value.active,
      value.clients_available,
    ].every((v) => typeof v === "boolean") ||
    (value.peak_cpu_percent !== null &&
      !integer(value.peak_cpu_percent, 0, 100)) ||
    (value.profile !== undefined && !validProfile(value.profile)) ||
    (value.active && !value.profile) ||
    (value.available && (value.profile || !(value.cake || value.fq_codel))) ||
    (value.clients_available &&
      !(value.lan && value.available && value.fq_codel))
  ) {
    throw new Error("Invalid SQM response");
  }
  return value;
}

// A dashboard sample describes interface traffic. It is not a speed test.
export function trafficSample(
  history: { stale: boolean; points: Point[] },
  device: string,
  lan: boolean,
) {
  const point = Array.isArray(history?.points)
    ? history.points.at(-1)
    : undefined;
  if (
    history?.stale !== false ||
    !point ||
    !Number.isFinite(Date.parse(point.sampled_at)) ||
    point.traffic_available !== true ||
    !Array.isArray(point.interfaces)
  )
    return null;
  const matches = point.interfaces.filter((row) => row?.name === device);
  if (matches.length !== 1) return null;
  const { rx_bytes_per_second: rx, tx_bytes_per_second: tx } = matches[0];
  const kbit = (v: number | null) =>
    v !== null && Number.isFinite(v) && v >= 0 ? (v * 8) / 1000 : null;
  return {
    at: point.sampled_at,
    up: kbit(lan ? rx : tx),
    down: kbit(lan ? tx : rx),
  };
}
