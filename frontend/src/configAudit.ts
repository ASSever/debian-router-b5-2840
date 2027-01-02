import { jsonBody, requireOK, type ApiRequest } from "./api";

export type AuditEvent = {
  id: number;
  time: string;
  session_id: string;
  correlation_id: string;
  action: string;
  object_type: string;
  result: string;
  revision_before: number | null;
  revision_after: number | null;
  source_revision: number | null;
};

type Draft = {
  revision: number;
  mode: "unknown" | "dhcp" | "static" | "pppoe";
};
export type AuditView = {
  events: AuditEvent[];
  next: number | null;
  cursors: number[];
  draft: Draft | null;
};

function record(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function revision(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

// Keep the display and the downloadable file on the same metadata-only schema.
function event(v: unknown): v is AuditEvent {
  return (
    record(v) &&
    Object.keys(v).length === 10 &&
    revision(v.id) &&
    v.id > 0 &&
    typeof v.time === "string" &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(v.time) &&
    Number.isFinite(Date.parse(v.time)) &&
    typeof v.session_id === "string" &&
    /^(?:[0-9a-f]{32})?$/.test(v.session_id) &&
    typeof v.correlation_id === "string" &&
    /^[A-Z2-7]{26}$/.test(v.correlation_id) &&
    [v.action, v.object_type, v.result].every(
      (field) => typeof field === "string" && /^[a-z0-9_-]{1,64}$/.test(field),
    ) &&
    [v.revision_before, v.revision_after, v.source_revision].every(
      (field) => field === null || revision(field),
    )
  );
}
function ordered(
  rows: unknown,
  limit: number,
  before?: number,
): rows is AuditEvent[] {
  if (!Array.isArray(rows) || rows.length > limit) return false;
  let upper = before ?? Infinity;
  for (const row of rows) {
    if (!event(row) || row.id >= upper) return false;
    upper = row.id;
  }
  return true;
}

async function draft(response: Response): Promise<Draft> {
  const data: unknown = await (await requireOK(response)).json();
  if (
    response.status !== 200 ||
    !record(data) ||
    data.version !== 1 ||
    !revision(data.revision) ||
    response.headers.get("ETag") !== '"' + data.revision + '"' ||
    !record(data.wan)
  )
    throw Error("draft");
  const mode = data.wan.mode;
  if (
    mode !== "dhcp" &&
    mode !== "static" &&
    mode !== "pppoe" &&
    mode !== "unknown"
  )
    throw Error("mode");
  return { revision: data.revision, mode };
}

export async function readAudit(
  api: ApiRequest,
  cursors: number[],
  signal: AbortSignal,
): Promise<AuditView> {
  const before = cursors.at(-1);
  const path = "/api/config/audit" + (before ? "?before=" + before : "");
  const response = await requireOK(await api(path, { signal }));
  const page: unknown = await response.json();
  if (
    response.status !== 200 ||
    !record(page) ||
    !ordered(page.events, 50, before) ||
    (page.next !== null &&
      (!revision(page.next) ||
        page.events.length !== 50 ||
        page.next !== page.events.at(-1)?.id))
  )
    throw Error("audit");
  const current = await api("/api/config/desired", { signal })
    .then(draft)
    .catch(() => null);
  signal.throwIfAborted();
  return { events: page.events, next: page.next, cursors, draft: current };
}

export function sourceFor(row: AuditEvent, view: AuditView) {
  if (
    row.object_type !== "desired-config" ||
    row.result !== "success" ||
    (row.action !== "save" && row.action !== "rollback") ||
    row.revision_before === null ||
    row.revision_after !== row.revision_before + 1 ||
    !view.draft ||
    row.revision_after > view.draft.revision
  )
    return null;
  return row.revision_before;
}

export async function restoreDraft(
  api: ApiRequest,
  current: number,
  source: number,
  signal: AbortSignal,
) {
  const body = jsonBody({ revision: source });
  const headers = new Headers(body.headers);
  headers.set("If-Match", '"' + current + '"');
  const response = await api("/api/config/desired/rollback", {
    ...body,
    method: "POST",
    headers,
    signal,
  });
  const saved = await draft(response);
  const correlation = response.headers.get("X-Correlation-ID");
  if (!correlation || saved.revision !== current + 1) throw Error("receipt");
  const fresh = await readAudit(api, [], signal);
  if (
    fresh.draft?.revision !== saved.revision ||
    fresh.draft.mode !== saved.mode ||
    !fresh.events.some(
      (row) =>
        row.correlation_id === correlation &&
        row.action === "rollback" &&
        sourceFor(row, fresh) === current &&
        row.source_revision === source,
    )
  )
    throw Error("readback");
  return fresh;
}

export async function downloadAudit(api: ApiRequest, signal: AbortSignal) {
  const response = await requireOK(
    await api("/api/config/audit/export", { signal }),
  );
  const data: unknown = await response.json();
  if (
    response.status !== 200 ||
    response.headers.get("Content-Disposition") !==
      'attachment; filename="router-audit.json"' ||
    !response.headers.get("Content-Type")?.startsWith("application/json") ||
    !record(data) ||
    Object.keys(data).length !== 1 ||
    !ordered(data.events, 1000)
  )
    throw Error("export");
  signal.throwIfAborted();
  const url = URL.createObjectURL(
    new Blob([JSON.stringify({ events: data.events })], {
      type: "application/json",
    }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "router-audit.json";
  try {
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return data.events.length;
}
