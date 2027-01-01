import type { ApiRequest } from "./api";
import { fileFormat } from "./configurationFile";
import type { Reservation, ReservationList } from "./dhcpReservations";

export type Item = Partial<Reservation> & {
  id?: string;
  zone?: string;
  observed_address?: string;
};
export type Batch = {
  expected_zone?: string;
  mode?: "merge" | "replace";
  items: Item[];
  delete?: string[];
  destructive?: boolean;
};
export type ReviewRow = Item & {
  input_id?: string;
  source: "items" | "delete" | "existing";
  index?: number;
  action: "change" | "add" | "delete" | "unchanged" | "conflict";
  before?: string;
  error?: string;
  warning?: string;
};
export type Review = {
  zone: string;
  id_prefix: string;
  revision: string;
  valid: boolean;
  mode: "merge" | "replace";
  rows: ReviewRow[];
  final: Reservation[] | null;
};
export type Operation = { id: string; batch: Batch; review: Review };
export type BatchResult =
  "verified" | "changed" | "uncertain" | "reverted" | "absent";

const path = "/api/network/lan/reservations/";
export const batchUnavailable =
  "Could not check the full list. Your draft is still here.";
export const incorrectFile =
  "Choose a B5 JSON or YAML file or paste a reservation list.";
export const batchLimit = "Use up to 256 input rows and 32 KiB per batch.";

export async function importRows(
  api: ApiRequest,
  source: File | string,
  signal: AbortSignal,
): Promise<Batch> {
  const pasted = typeof source === "string";
  const format = pasted
    ? source.trimStart().startsWith("{")
      ? "json"
      : "yaml"
    : fileFormat(source);
  const size = pasted ? new TextEncoder().encode(source).length : source.size;
  if (!format || !size) throw new Error(incorrectFile);
  if (size > 2 * 1024 * 1024)
    throw new Error("The settings file exceeds 2 MiB.");
  const body = pasted ? source : await source.arrayBuffer();
  signal.throwIfAborted();
  const res = await api(path + "import", {
    method: "POST",
    body,
    headers: { "Content-Type": "application/" + format },
    timeoutMs: 30000,
    signal,
  });
  if (!res.ok)
    throw new Error(
      res.status === 400 || res.status === 415
        ? incorrectFile
        : batchUnavailable,
    );
  const batch: Batch = await res.json();
  if (
    !Array.isArray(batch?.items) ||
    batch.items.length > 256 ||
    batch.items.some(
      (row) =>
        !row ||
        typeof row !== "object" ||
        Object.values(row).some((value) => typeof value !== "string"),
    ) ||
    (batch.delete !== undefined &&
      (!Array.isArray(batch.delete) ||
        batch.delete.length > 128 ||
        batch.delete.some((id) => typeof id !== "string")))
  )
    throw new Error(incorrectFile);
  return batch;
}

function json(data: unknown, signal: AbortSignal) {
  const body = JSON.stringify(data);
  if (new TextEncoder().encode(body).length > 32768)
    throw new Error(batchLimit);
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
    signal,
    timeoutMs: 22000,
  };
}

export async function reviewBatch(
  api: ApiRequest,
  batch: Batch,
  signal: AbortSignal,
): Promise<Review> {
  const response = await api(path + "preview", json(batch, signal));
  if (![200, 422].includes(response.status)) throw new Error(batchUnavailable);
  const review: Review = await response.json();
  if (
    review?.zone !== batch.expected_zone ||
    review.mode !== (batch.mode ?? "merge") ||
    !/^[0-9a-f]{16}$/.test(review.id_prefix) ||
    !/^[0-9a-f]{64}$/.test(review.revision) ||
    review.valid !== (response.status === 200) ||
    !Array.isArray(review.rows) ||
    review.rows.length > 512 ||
    review.rows.some(
      (r) =>
        !r ||
        !["items", "existing", "delete"].includes(r.source) ||
        !["add", "change", "delete", "unchanged", "conflict"].includes(
          r.action,
        ) ||
        (review.valid && (r.action === "conflict" || r.error)),
    ) ||
    !["items", "delete"].every((source) => {
      const rows = review.rows.filter((r) => r.source === source);
      return (
        rows.length ===
          (source === "items"
            ? batch.items.length
            : (batch.delete?.length ?? 0)) &&
        rows.every((r, i) => r.index === i + 1)
      );
    }) ||
    (review.valid
      ? !Array.isArray(review.final) ||
        review.final.length > 128 ||
        review.final.some(
          (row) =>
            !row ||
            typeof row.mac !== "string" ||
            typeof row.address !== "string",
        )
      : review.final !== null)
  )
    throw new Error(batchUnavailable);
  if (review.valid)
    json(
      {
        id: review.id_prefix + "0".repeat(32),
        revision: review.revision,
        batch,
      },
      signal,
    );
  return review;
}

export function prepareBatch(review: Review, batch: Batch): Operation {
  const suffix = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  const id = review.id_prefix + suffix;
  return { id, batch, review };
}

export function matchesFinal(
  list: ReservationList | undefined,
  review: Review,
) {
  return (
    list?.managed &&
    list.zone === review.zone &&
    review.final?.length === list.entries.length &&
    review.final.every(
      (row, i) =>
        row.mac === list.entries[i].mac &&
        row.address === list.entries[i].address,
    )
  );
}

// Do not replay a POST when its reply is lost. Ask for the same decision
// and compare it with the list fetched by the shared provider.
export async function sendBatch(
  api: ApiRequest,
  op: Operation,
  signal: AbortSignal,
  readOnly: boolean,
): Promise<BatchResult> {
  const { id, batch, review } = op;
  if (
    !review.valid ||
    !review.final ||
    review.zone !== batch.expected_zone ||
    !id.startsWith(review.id_prefix)
  )
    return "changed";
  if (!readOnly) {
    const options = json({ id, revision: review.revision, batch }, signal);
    const res = await api(path + "batch", options).catch(() => null);
    if (res?.status === 409) return "changed";
    if (res && res.status >= 400 && res.status < 500) return "reverted";
  }
  signal.throwIfAborted();
  const decision = await lookupBatch(api, id, signal);
  if (decision === "absent" && readOnly) return "absent";
  if (decision === "reverted") return "reverted";
  return decision === "confirmed" ? "verified" : "uncertain";
}

export const validBatchID = (id: string) => /^[0-9a-f]{48}$/.test(id);
type Decision =
  "confirmed" | "unchanged" | "pending" | "absent" | "uncertain" | "reverted";

// A receipt describes one operation. Only the original draft can establish
// whether the current list still matches that operation's expected result.
export async function lookupBatch(
  api: ApiRequest,
  id: string,
  signal: AbortSignal,
): Promise<Decision> {
  if (!validBatchID(id)) return "uncertain";
  const result = await api(path + "batch?id=" + id, {
    signal,
    timeoutMs: 10000,
  });
  if (result.status === 404) return "absent";
  if (!result.ok) return "uncertain";
  const reply = await result.json();
  if (reply?.id !== id) return "uncertain";
  if (reply.stage === "applying") return "pending";
  if (reply.stage === "rolled-back") return "reverted";
  if (
    reply.stage !== "confirmed" ||
    typeof reply.revision !== "string" ||
    !/^[a-f0-9]{64}$/.test(reply.revision) ||
    typeof reply.changed !== "boolean"
  )
    return "uncertain";
  return reply.changed ? "confirmed" : "unchanged";
}

const reasons: Record<string, string> = {
  invalid_mac: "Enter a unicast MAC address.",
  invalid_ipv4: "Enter an IPv4 address without leading zeros.",
  id_mismatch: "Correct the row ID or clear it to use the MAC.",
  duplicate_id: "This row ID appears twice.",
  duplicate_mac: "This MAC appears twice.",
  duplicate_ip: "This IPv4 address appears twice.",
  duplicate_operation: "A row cannot be edited and removed together.",
  unknown_id: "This reservation no longer exists.",
  outside_or_reserved: "Choose a usable address in the current LAN.",
  router_or_gateway: "This address belongs to the router or gateway.",
  address_occupied: "Another reservation holds this address.",
  lease_conflict: "Another client has an active lease for this address.",
  device_unconfirmed: "Refresh the device to verify its current address.",
  reservation_limit: "Keep no more than 128 reservations.",
  renew_lease: "Renew the lease on this client.",
  lease_retained: "The current lease will remain active.",
};
export const actions: Record<ReviewRow["action"], string> = {
  add: "New reservation",
  change: "Changed address",
  delete: "Removal",
  conflict: "Conflict",
  unchanged: "Unchanged",
};
export function reason(code: string) {
  return Object.hasOwn(reasons, code) ? reasons[code] : "Check this row.";
}

export function counts(review: Review) {
  const count = (action: string) =>
    review.rows.filter((r) => r.action === action).length;
  const adds = count("add"),
    changes = count("change"),
    deletes = count("delete");
  return { adds, changes, deletes, total: adds + changes + deletes };
}
