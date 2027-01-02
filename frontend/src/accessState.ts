export type Limits = { idle: number; absolute: number };
export type Inventory = {
  revision: string;
  policy: Limits;
  sessions: Array<{
    id: string;
    current: boolean;
    created: number;
    seen: number;
    expires: number;
    limit: number;
  }>;
};
export type Certificate = {
  name: string;
  fingerprint: string;
  expires: string;
  expired: boolean;
  original: boolean;
  staged: string;
  invalid: boolean;
  revision: string;
  deadline?: string;
  https443: boolean;
  https8443: boolean;
  ipv6: boolean;
};
const digest = (s: string) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
export function validLimits(p: Limits) {
  return (
    Number.isInteger(p?.idle) &&
    Number.isInteger(p?.absolute) &&
    p.idle >= 1 &&
    p.idle <= p.absolute &&
    p.absolute <= 720
  );
}
export function inventory(value: Inventory) {
  const entries = value?.sessions;
  if (
    !digest(value?.revision) ||
    !validLimits(value.policy) ||
    !Array.isArray(entries) ||
    entries.length > 128 ||
    entries.some(
      (r) =>
        !r ||
        typeof r.current !== "boolean" ||
        typeof r.id !== "string" ||
        !/^[a-f0-9]{32}$/.test(r.id) ||
        ![r.created, r.seen, r.expires, r.limit].every(
          (n) => Number.isSafeInteger(n) && n >= 0 && n <= 8640000000000,
        ) ||
        r.expires > r.limit,
    ) ||
    entries.filter((r) => r.current).length !== 1 ||
    new Set(entries.map((r) => r.id)).size !== entries.length
  )
    throw Error();
  return value;
}
export function matchesInventory(
  before: Inventory,
  after: Inventory,
  choice: string,
  limits?: Limits,
) {
  const current = before.sessions.find((row) => row.current);
  const ids = before.sessions
    .filter((row) => row.current || (choice !== "others" && row.id !== choice))
    .map((row) => row.id);
  const expected = limits ?? before.policy;
  return (
    !!current &&
    after.sessions.some((row) => row.current && row.id === current.id) &&
    ids.length === after.sessions.length &&
    after.sessions.every((row) => ids.includes(row.id)) &&
    after.policy.idle === expected.idle &&
    after.policy.absolute === expected.absolute
  );
}
export function certificate(value: Certificate) {
  if (
    !digest(value?.revision) ||
    !digest(value.fingerprint) ||
    (value.staged !== "" && !digest(value.staged)) ||
    typeof value.name !== "string" ||
    !value.name ||
    typeof value.expires !== "string" ||
    !Number.isFinite(Date.parse(value.expires)) ||
    (value.deadline !== undefined &&
      (typeof value.deadline !== "string" ||
        !Number.isFinite(Date.parse(value.deadline)))) ||
    ![
      value.expired,
      value.original,
      value.invalid,
      value.https443,
      value.https8443,
      value.ipv6,
    ].every((v) => typeof v === "boolean")
  )
    throw Error();
  return value;
}
export const trials = {
  import: "Try staged certificate",
  original: "Try original certificate",
  cancel: "Cancel trial",
  confirm: "Confirm new certificate",
};
export type Trial = keyof typeof trials;
export function availableTrials(state: Certificate): Trial[] {
  if (state.deadline) return ["cancel", "confirm"];
  const actions: Trial[] = [];
  if (state.staged && state.staged !== state.fingerprint)
    actions.push("import");
  if (!state.original) actions.push("original");
  return actions;
}
export function matchesTrial(
  old: Certificate,
  next: Certificate,
  action: Trial,
) {
  if (next.name !== old.name || old.revision === next.revision) return false;
  switch (action) {
    case "import":
      return (
        !!next.deadline && next.fingerprint === old.staged && !next.original
      );
    case "original":
      return !!next.deadline && next.original;
    case "cancel":
      return !next.deadline && next.fingerprint !== old.fingerprint;
    case "confirm":
      return !next.deadline && next.fingerprint === old.fingerprint;
  }
}
