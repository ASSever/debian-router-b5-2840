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

export async function exchange(
  api: ApiRequest,
  signal: AbortSignal,
  body: Record<string, unknown>,
): Promise<View> {
  // Only mode=read is passive. Never queue a review or an apply for later.
  if (body.mode === "read" && document.hidden) await waitForTab(signal);
  signal.throwIfAborted();
  const started = Date.now();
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
  if (
    !v?.revision ||
    !Array.isArray(v.policy?.rules) ||
    !Array.isArray(v.forecast) ||
    !v.forecast.length ||
    !Array.isArray(v.devices) ||
    !Array.isArray(v.destinations)
  )
    throw new Error(offline);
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
