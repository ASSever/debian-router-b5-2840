import { waitForTab } from "./waitForTab";
import type { ApiRequest } from "./api";
import type { Review, Row } from "./configurationFile";
import { different } from "./drafts";

export type Group = { id: string; name: string; members: string[] };
export type Rule = {
  id: string;
  source: string;
  destination: string;
  protocol: string;
  profile: string;
};
export type Policy = { groups: Group[]; aliases: string[]; rules: Rule[] };
export type Flow = {
  packet: {
    source: string;
    destination: string;
    protocol: string;
    port: number;
  };
  source: string;
  reason: string;
  path: string;
  rule?: string;
  matches: string[];
  until: number;
  domain?: { state: string; names: string[]; chain?: string[]; until?: number };
};
export type View = {
  revision: string;
  generation: number;
  policy: Policy;
  devices: string[];
  destinations: string[];
  forecast: Flow[];
  shared: boolean;
  receipt?: string;
  expires?: number;
  at: number;
  deadline: number;
  allowed: number;
  denied: number;
  started: number;
};
export const empty: Policy = { groups: [], aliases: [], rules: [] };
export const offline =
  "Isolated agent unavailable. No route has been verified.";
export const stale =
  "The session changed. Read the rules again before editing.";
export const invalid =
  "Check the groups, source, destination and action profile.";
export const endpoint = "/api/network/path/editor";

const labels = (v: string[]) =>
  Array.isArray(v) && v.every((item) => typeof item === "string");
const id32 = (v: unknown) => typeof v === "string" && /^[a-f0-9]{32}$/.test(v);

export function pathTime(view: View, clock = performance.now()) {
  // Start charging time before the request. A slow or hidden tab cannot
  // extend a receipt, even if the user resets the system clock.
  return view.at + Math.max(0, Math.ceil((clock - view.started) / 1000));
}
function validPolicy(p: Policy) {
  return (
    !!p &&
    labels(p.aliases) &&
    p.aliases.length <= 8 &&
    Array.isArray(p.groups) &&
    p.groups.length <= 8 &&
    p.groups.every(
      (g) =>
        g &&
        typeof g.id === "string" &&
        typeof g.name === "string" &&
        labels(g.members),
    ) &&
    Array.isArray(p.rules) &&
    p.rules.length <= 24 &&
    p.rules.every(
      (r) =>
        r &&
        [r.id, r.source, r.destination, r.profile, r.protocol].every(
          (s) => typeof s === "string",
        ),
    )
  );
}
function validForecast(f: Flow) {
  return (
    !!f?.packet &&
    [
      f.source,
      f.packet.source,
      f.packet.destination,
      f.packet.protocol,
      f.reason,
      f.path,
    ].every((s) => typeof s === "string") &&
    Number.isInteger(f.packet.port) &&
    Number.isInteger(f.until) &&
    labels(f.matches) &&
    (f.rule === undefined || typeof f.rule === "string") &&
    (!f.domain ||
      (typeof f.domain.state === "string" && labels(f.domain.chain ?? [])))
  );
}
function validView(v: View) {
  return (
    id32(v?.revision) &&
    Number.isSafeInteger(v.generation) &&
    v.generation >= 0 &&
    validPolicy(v.policy) &&
    labels(v.devices) &&
    labels(v.destinations) &&
    Array.isArray(v.forecast) &&
    v.forecast.length > 0 &&
    v.forecast.every(validForecast) &&
    Number.isSafeInteger(v.at) &&
    v.at > 0 &&
    Number.isSafeInteger(v.deadline) &&
    Number.isSafeInteger(v.allowed) &&
    Number.isSafeInteger(v.denied) &&
    typeof v.shared === "boolean" &&
    (v.receipt === undefined
      ? v.expires === undefined
      : id32(v.receipt) &&
        Number.isSafeInteger(v.expires) &&
        (v.expires ?? 0) <= v.at + 30)
  );
}
export async function exchange(
  api: ApiRequest,
  signal: AbortSignal,
  body: Record<string, unknown>,
): Promise<View> {
  // Only mode=read is passive. Never queue a review or an apply for later.
  if (body.mode === "read" && document.hidden) await waitForTab(signal);
  signal.throwIfAborted();
  if (body.mode !== "read" && document.hidden) throw new Error(stale);
  const started = performance.now();
  const response = await api(endpoint, {
    signal,
    method: body.mode === "apply" ? "PUT" : "POST",
    body: JSON.stringify(body),
    headers: { "Content-Type": "application/json" },
  });
  if (!response.ok)
    throw new Error(
      response.status === 409
        ? stale
        : response.status === 400
          ? invalid
          : offline,
    );
  const v: View = await response.json();
  if (!validView(v)) throw new Error(offline);
  if (body.mode === "review" && v.revision !== body.revision)
    throw new Error(stale);
  if (
    body.mode === "apply" &&
    (v.revision === body.revision || different(v.policy, body.policy))
  )
    throw new Error(stale);
  if (body.mode === "read" && document.hidden) await waitForTab(signal);
  signal.throwIfAborted();
  return { ...v, started };
}
export function applies(policy: Policy, r: Rule, key: string) {
  return (
    r.source === "device:" + key ||
    policy.groups.some(
      (g) => r.source === "group:" + g.id && g.members.includes(key),
    )
  );
}

// Include removed group members as well as additions. Relative ordering
// matters only among rules that can match this device.
export function affected(before: Policy, after: Policy, devices: string[]) {
  function slice(p: Policy, key: string) {
    return {
      groups: p.groups.filter((g) => g.members.includes(key)),
      rules: p.rules.filter((r) => applies(p, r, key)),
    };
  }
  return devices.filter((key) =>
    different(slice(before, key), slice(after, key)),
  );
}

export function preview(current: Policy, next: Policy): Review {
  const rows: Row[] = [];
  function row(path: string, before: unknown, after: unknown, order = false) {
    if (!different(before, after)) return;
    const action = order
      ? "reorder"
      : before === undefined
        ? "create"
        : after === undefined
          ? "delete"
          : "change";
    rows.push({
      number: rows.length + 1,
      action,
      path: "routing." + path,
      before,
      after,
      owner: "routing",
      check: "traffic",
      risk:
        action === "delete" ? ["connectivity", "removal"] : ["connectivity"],
      restart: [],
      requires: [],
    });
  }
  for (const field of ["groups", "rules"] as const) {
    const before = current[field],
      after = next[field];
    const ids = new Set([...before, ...after].map((e) => e.id));
    for (const id of ids)
      row(
        field + "." + id,
        before.find((e) => e.id === id),
        after.find((e) => e.id === id),
      );
  }
  for (const a of new Set([...current.aliases, ...next.aliases]))
    row(
      "profiles." + a,
      current.aliases.find((x) => x === a),
      next.aliases.find((x) => x === a),
    );
  row(
    "priority",
    current.rules.map((x) => x.id),
    next.rules.map((x) => x.id),
    true,
  );
  return {
    rows,
    mode: "preview",
    receipt: "",
    expires_at: "",
    deletions: rows.filter((r) => r.action === "delete").length,
  };
}

export function nextId(items: { id: string }[], prefix: string) {
  let i = 1;
  while (items.some((item) => item.id === prefix + i)) i++;
  return prefix + i;
}
