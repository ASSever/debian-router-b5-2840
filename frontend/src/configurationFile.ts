import type { ApiRequest } from "./api";

export type Format = "json" | "yaml";
export type Issue = {
  path: string;
  line: number;
  column: number;
  fix: string;
  fix_en: string;
};

export type Row = {
  number: number;
  path: string;
  owner: string;
  action: "change" | "create" | "delete" | "reorder";
  before?: unknown;
  after?: unknown;
  risk: string[];
  restart: string[];
  requires: string[];
  check: string;
};

export type Review = {
  rows: Row[];
  deletions: number;
  new_address?: string;
  receipt: string;
  expires_at: string;
  mode: "preview";
};

export type Outcome =
  | { kind: "failed"; message: string; issues?: Issue[]; truncated?: boolean }
  | {
      kind: "review";
      plan: Review;
      replaced: boolean;
      lifetime: number;
      expires: number;
      readiness: string | null;
    };

const limit = 2 * 1024 * 1024;
const invalid =
  "Choose a JSON or YAML settings file. Use archive recovery for ZIP and age files.";
const tooBig = "The settings file exceeds 2 MiB.";
export const unavailable =
  "Could not read the settings. Check the connection and try again.";

function failure(status: number) {
  switch (status) {
    case 401:
    case 403:
      return "Sign in as administrator and try again.";
    case 409:
      return "Settings are busy or have changed. Wait a moment and try again.";
    case 413:
      return tooBig;
    case 415:
      return invalid;
    case 422:
      return "The current settings cannot be represented in this format.";
    default:
      return unavailable;
  }
}

export function fileFormat(file: File): Format | undefined {
  const name = file.name.toLowerCase();
  if (name.endsWith(".json")) return "json";
  if (name.endsWith(".yaml") || name.endsWith(".yml")) return "yaml";
}

export async function downloadSettings(
  api: ApiRequest,
  format: Format,
  signal: AbortSignal,
) {
  const res = await api("/api/config/export?format=" + format, {
    headers: { "X-Router-Export": "1" },
    timeoutMs: 30000,
    signal,
  });
  if (!res.ok) return failure(res.status);
  const filename = "router-configuration." + format;
  if (
    res.headers.get("Content-Type")?.split(";")[0] !==
      "application/" + format ||
    res.headers.get("Content-Disposition") !==
      `attachment; filename="${filename}"`
  )
    return unavailable;
  const blob = await res.blob();
  if (!blob.size || blob.size > limit) return unavailable;
  signal.throwIfAborted();
  const link = document.createElement("a");
  link.download = filename;
  const url = URL.createObjectURL(blob);
  link.href = url;
  try {
    link.click();
  } finally {
    const revoke = () => URL.revokeObjectURL(url);
    const timer = window.setTimeout(revoke, 30000);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        revoke();
      },
      { once: true },
    );
  }
  return blob.size;
}

function strings(items: unknown): items is string[] {
  return Array.isArray(items) && items.every((s) => typeof s === "string");
}

const actions = ["create", "change", "delete", "reorder"];

function validReview(plan: Review) {
  return (
    plan?.mode === "preview" &&
    typeof plan.receipt === "string" &&
    /^p1\.[0-9]{1,19}\.[0-9a-f]{64}$/.test(plan.receipt) &&
    Number.isFinite(Date.parse(plan.expires_at)) &&
    (plan.new_address === undefined || typeof plan.new_address === "string") &&
    Array.isArray(plan.rows) &&
    plan.rows.every(
      (row, i) =>
        row?.number === i + 1 &&
        actions.includes(row.action) &&
        typeof row.path === "string" &&
        typeof row.owner === "string" &&
        typeof row.check === "string" &&
        strings(row.restart) &&
        strings(row.risk) &&
        strings(row.requires),
    ) &&
    plan.deletions === plan.rows.filter((row) => row.action === "delete").length
  );
}

// The comparison endpoint runs the same strict validation with one snapshot.
// Keep the browser out of YAML parsing and never send a local file name.
export async function inspectSettings(
  api: ApiRequest,
  file: File,
  signal: AbortSignal,
  receipt?: string,
): Promise<Outcome> {
  const format = fileFormat(file);
  if (!file.size)
    return { kind: "failed", message: "The selected file is empty." };
  if (file.size > limit) return { kind: "failed", message: tooBig };
  if (!format) return { kind: "failed", message: invalid };
  const bytes = await file.arrayBuffer();
  if (bytes.byteLength !== file.size)
    return { kind: "failed", message: unavailable };
  const prefix = new TextDecoder().decode(bytes.slice(0, 40));
  if (
    prefix.startsWith("PK") ||
    prefix.startsWith("age-encryption.org/") ||
    prefix.startsWith("-----BEGIN AGE")
  ) {
    return { kind: "failed", message: invalid };
  }
  signal.throwIfAborted();
  const headers = new Headers({
    "Content-Type": "application/" + format,
    "X-Router-Plan": "1",
  });
  if (receipt) headers.set("If-Match", JSON.stringify(receipt));
  const started = performance.now();
  const res = await api("/api/config/compare", {
    method: "POST",
    body: bytes,
    headers,
    signal,
    timeoutMs: 30000,
  });
  if (res.status === 400 || res.status === 422) {
    const data = await res.json();
    if (
      Array.isArray(data?.issues) &&
      data.issues.length &&
      data.issues.length <= 32 &&
      data.issues.every(
        (v: Issue) =>
          typeof v?.path === "string" &&
          Number.isInteger(v.line) &&
          Number.isInteger(v.column) &&
          typeof v.fix === "string" &&
          typeof v.fix_en === "string",
      )
    ) {
      return {
        kind: "failed",
        message: "Correct the file and select it again.",
        issues: data.issues,
        truncated: data.truncated === true,
      };
    }
    return { kind: "failed", message: invalid };
  }
  const replaced = res.status === 412;
  if (res.status !== 200 && !replaced)
    return { kind: "failed", message: failure(res.status) };
  const data = await res.json();
  const plan: Review = replaced ? data?.preview : data;
  if (
    !validReview(plan) ||
    (replaced
      ? !receipt || data.error !== "preview_stale" || plan.receipt === receipt
      : res.headers.get("ETag") !== JSON.stringify(plan.receipt) ||
        (receipt && receipt !== plan.receipt))
  ) {
    return { kind: "failed", message: unavailable };
  }
  const server = Date.parse(res.headers.get("Date") || "");
  const remaining =
    Date.parse(plan.expires_at) -
    (Number.isFinite(server) ? server : Date.now());
  const lifetime = Math.max(
    0,
    Math.min(120000, remaining) - (performance.now() - started),
  );
  return {
    kind: "review",
    plan,
    replaced,
    lifetime,
    expires: performance.now() + lifetime,
    readiness: replaced ? null : res.headers.get("X-Router-Plan"),
  };
}
