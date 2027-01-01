import { createContext, useContext } from "react";
import type { ApiRequest } from "./api";
import type { BatchResult, Operation } from "./reservationBatch";

export type Reservation = { mac: string; address: string };
export type ReservationList = {
  zone: string;
  managed: boolean;
  entries: Reservation[];
};
export type Change = {
  previous?: Reservation;
  desired?: Reservation;
  device?: { zone: string; observed_address?: string };
};
export type Feedback = { message: string; error: boolean; device?: string };
export const ReservationContext = createContext<{
  list?: ReservationList;
  busy: boolean;
  writing: boolean;
  stale: boolean;
  feedback?: Feedback;
  refresh: () => void;
  change: (change: Change) => Promise<boolean>;
  batchChange: (op: Operation, readOnly: boolean) => Promise<BatchResult>;
} | null>(null);

export function useReservations() {
  const state = useContext(ReservationContext);
  if (!state) throw new Error("ReservationsProvider is required");
  return state;
}

function canonicalMAC(mac: string) {
  return mac
    .toLowerCase()
    .replaceAll("-", ":")
    .replace(/^(\w\w)(\w\w)\.(\w\w)(\w\w)\.(\w\w)(\w\w)$/, "$1:$2:$3:$4:$5:$6");
}

export function lookup(list: ReservationList | undefined, mac: string) {
  const canonical = canonicalMAC(mac);
  return list?.entries.find((entry) => entry.mac === canonical);
}

const endpoint = "/api/network/lan/reservations";
const messages: Record<string, string> = {
  invalid_reservation:
    "Enter a unicast Ethernet MAC and a usable IPv4 address in the LAN subnet.",
  reservation_conflict:
    "Another reservation already uses this MAC or IPv4 address.",
  reservation_lease_conflict:
    "Another client has an active lease for this address.",
  reservation_changed:
    "The reservation changed. Refresh and review it before saving.",
  reservation_device_unconfirmed:
    "The router could not confirm this MAC and IPv4 address. Refresh the device observations.",
  reservation_missing: "This reservation was removed. Refresh the list.",
  reservation_limit: "The reservation list is full.",
  network_change_pending: "Finish the pending LAN change first.",
};

function validIPv4(address: string) {
  return (
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(address) &&
    address
      .split(".")
      .every((part) => Number(part) <= 255 && String(Number(part)) === part)
  );
}
function validMAC(mac: string) {
  return (
    /^[a-f0-9][02468ace](?::[a-f0-9]{2}){5}$/.test(mac) &&
    mac !== "00:00:00:00:00:00"
  );
}

// Local checks cover only known assignments. Subnet, lease and owner checks
// require fresh state on the router, including when a draft has been open.
export function reservationProblem(list: ReservationList, change: Change) {
  if (!change.desired) return;
  const { mac, address } = change.desired;
  const canonical = canonicalMAC(mac);
  if (
    !validMAC(canonical) ||
    (mac.includes(":") && mac.includes("-")) ||
    !validIPv4(address)
  )
    return messages.invalid_reservation;
  const others = list.entries.filter(
    (entry) => entry.mac !== change.previous?.mac,
  );
  if (
    others.some((entry) => entry.mac === canonical || entry.address === address)
  )
    return messages.reservation_conflict;
  if (others.length >= 128) return messages.reservation_limit;
}

export async function loadReservations(
  api: ApiRequest,
  signal?: AbortSignal,
): Promise<ReservationList> {
  const response = await api(endpoint, { timeoutMs: 8_000, signal });
  if (!response.ok) throw new Error("Could not load DHCP reservations.");
  const list: ReservationList = await response.json();
  if (
    typeof list.zone !== "string" ||
    !list.zone ||
    list.zone.length > 15 ||
    typeof list.managed !== "boolean" ||
    !Array.isArray(list.entries) ||
    list.entries.length > 128 ||
    list.entries.some(
      (entry) =>
        typeof entry.mac !== "string" ||
        !validMAC(entry.mac) ||
        typeof entry.address !== "string" ||
        !validIPv4(entry.address),
    ) ||
    new Set(list.entries.map((entry) => entry.mac)).size !==
      list.entries.length ||
    new Set(list.entries.map((entry) => entry.address)).size !==
      list.entries.length
  )
    throw new Error("Could not load DHCP reservations.");
  return list;
}

export class ReservationError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function changeReservation(
  api: ApiRequest,
  zone: string,
  { previous, desired, device }: Change,
  signal: AbortSignal,
) {
  const response = await api(endpoint, {
    method: !desired ? "DELETE" : previous ? "PATCH" : "POST",
    signal,
    timeoutMs: 18_000,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      previous_mac: previous?.mac,
      previous_address: previous?.address,
      expected_zone: zone,
      reservation: desired,
      ...device,
    }),
  });
  if (response.status !== 204) {
    const body = await response.json().catch(() => null);
    throw new ReservationError(
      response.status,
      typeof body?.error === "string" && Object.hasOwn(messages, body.error)
        ? messages[body.error]
        : "Could not update DHCP reservations.",
    );
  }
}
