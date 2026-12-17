import type { ApiRequest } from "./api";

export type Reservation = { mac: string; address: string };
export type ReservationList = { managed: boolean; entries: Reservation[] };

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

export async function loadReservations(
  api: ApiRequest,
  signal?: AbortSignal,
): Promise<ReservationList> {
  const response = await api(endpoint, { timeoutMs: 8_000, signal });
  if (!response.ok) throw new Error("Could not load DHCP reservations.");
  return response.json();
}

export async function changeReservation(
  api: ApiRequest,
  method: "POST" | "PATCH" | "DELETE",
  previous?: Reservation,
  reservation?: Reservation,
  device?: { zone: string; observed_address?: string },
) {
  const response = await api(endpoint, {
    method,
    timeoutMs: 18_000,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      previous_mac: previous?.mac,
      previous_address: previous?.address,
      reservation,
      ...device,
    }),
  });
  if (!response.ok) {
    const { error } = await response.json();
    throw new Error(messages[error] ?? "Could not update DHCP reservations.");
  }
}
