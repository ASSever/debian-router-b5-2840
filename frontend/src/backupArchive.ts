import type { Estimate, Evidence, Report } from "./BackupReport";
import { jsonBody, type ApiRequest } from "./api";

export type Schedule = {
  revision: string;
  enabled: boolean;
  recipient: string;
  hours: number;
  keep: number;
  mib: number;
};
export type ScheduleState = Evidence & {
  config: Schedule;
  count: number;
  bytes: number;
  latest: number;
  failed: boolean;
};
export const components = {
  devices: "Device names, notes and offline thresholds",
  monitor: "Monitor configuration",
  network: "LAN DHCP address pool",
} as const;
export type Component = keyof typeof components;
export type Preview = {
  plan: string;
  created: string;
  version: number;
  bytes: number;
  entries: number;
  schema: number;
  report: Report;
  differences: { component: Component; changes: number; available: boolean }[];
};

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function count(
  value: unknown,
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= min &&
    value <= max
  );
}
function report(v: unknown): v is Report {
  return (
    object(v) &&
    count(v.version, 1, 5) &&
    count(v.bytes, 1) &&
    typeof v.integrity === "boolean" &&
    typeof v.decrypted === "boolean" &&
    (v.secrets === "references" || v.secrets === "legacy") &&
    [v.included, v.excluded, v.missing].every(
      (set) =>
        set === null ||
        (Array.isArray(set) && set.every((id) => typeof id === "string")),
    )
  );
}
function revision(v: unknown): v is string {
  // loadSchedule accepts any non-empty revision. Older routers may store hex.
  return typeof v === "string" && v.length > 0;
}
export function isEstimate(v: unknown): v is Estimate {
  return (
    object(v) &&
    report(v.report) &&
    v.report.integrity &&
    count(v.encrypted_bytes, v.report.bytes) &&
    (v.free === null || count(v.free)) &&
    typeof v.encryption_required === "boolean" &&
    revision(v.schedule_revision)
  );
}

export function isSchedule(v: unknown): v is ScheduleState {
  if (!object(v) || !object(v.config) || !object(v.history)) return false;
  const c = v.config;
  return (
    revision(c.revision) &&
    typeof c.enabled === "boolean" &&
    typeof c.recipient === "string" &&
    ((!c.enabled && !c.recipient) || /^age1[a-z0-9]{58}$/.test(c.recipient)) &&
    count(c.hours, 1, 720) &&
    count(c.keep, 1, 64) &&
    count(c.mib, 1, 4096) &&
    count(v.count) &&
    count(v.bytes) &&
    count(v.latest) &&
    count(v.restored) &&
    [v.failed, v.history_unavailable, v.truncated, v.protection_error].every(
      (x) => typeof x === "boolean",
    ) &&
    (v.protected === undefined || typeof v.protected === "string") &&
    [v.history.scheduled, v.history.manual].every(
      (attempts) =>
        object(attempts) &&
        [attempts.success, attempts.failure].every(
          (item) =>
            item === undefined ||
            (object(item) &&
              count(item.at) &&
              (item.problem === undefined ||
                typeof item.problem === "string") &&
              (item.report === undefined || report(item.report))),
        ),
    ) &&
    (v.items === null ||
      (Array.isArray(v.items) &&
        v.items.every(
          (item) =>
            object(item) &&
            typeof item.name === "string" &&
            count(item.at) &&
            count(item.bytes) &&
            (item.verified_at === undefined || count(item.verified_at)) &&
            (item.recipient === undefined ||
              typeof item.recipient === "string") &&
            (item.report === undefined || report(item.report)),
        )))
  );
}
export function matches(saved: Schedule, input: Schedule) {
  return (
    saved.hours === input.hours &&
    saved.keep === input.keep &&
    saved.enabled === input.enabled &&
    saved.mib === input.mib &&
    saved.recipient === input.recipient
  );
}

export function validPreview(v: unknown, encrypted: boolean): v is Preview {
  return (
    object(v) &&
    typeof v.plan === "string" &&
    /^[A-Z2-7]{26}$/.test(v.plan) &&
    typeof v.created === "string" &&
    Number.isFinite(Date.parse(v.created)) &&
    count(v.entries, 1) &&
    v.schema === 2 &&
    report(v.report) &&
    v.report.integrity &&
    v.report.decrypted === encrypted &&
    v.version === v.report.version &&
    v.bytes === v.report.bytes &&
    Array.isArray(v.differences) &&
    v.differences.length === Object.keys(components).length &&
    v.differences.every(
      (d) =>
        object(d) &&
        typeof d.component === "string" &&
        Object.hasOwn(components, d.component) &&
        count(d.changes) &&
        typeof d.available === "boolean",
    ) &&
    new Set(v.differences.map((d) => d.component)).size === v.differences.length
  );
}

export function validReceipt(
  v: unknown,
  status: number,
  selection: Component[],
) {
  return (
    object(v) &&
    v.network === selection.includes("network") &&
    ((status === 200 && v.finalization_pending === undefined) ||
      (status === 202 && v.finalization_pending === true))
  );
}

// The short-lived cookie belongs to one session and one action. Never reuse it.
export async function allowed(
  api: ApiRequest,
  action: "backup" | "restore",
  password: string,
  signal: AbortSignal,
) {
  if (!password || signal.aborted) return false;
  const res = await api("/api/auth/archive-permit", {
    method: "POST",
    ...jsonBody({ action, password }),
    signal,
  });
  return res.status === 204 && !signal.aborted;
}

export async function verifiedBackup(response: Response, encrypted: boolean) {
  const filename = encrypted ? "router-backup.zip.age" : "router-backup.zip";
  const type = encrypted ? "application/octet-stream" : "application/zip";
  const file = await response.blob();
  if (
    response.status !== 200 ||
    !file.size ||
    file.type !== type ||
    response.headers.get("Content-Disposition") !==
      'attachment; filename="' + filename + '"'
  )
    return;
  const data = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", data);
  const hex = Array.from(new Uint8Array(digest), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
  if (hex !== response.headers.get("X-Backup-SHA256")) return;
  return { filename, hex, file };
}
