export type Profile = {
  id: string;
  enabled: boolean;
  type: string;
  provider: string;
  endpoint: string;
  record: string;
  device: string;
  interface: string;
  address_url: string;
  interval_seconds: number;
  allow_private: boolean;
};
export type Row = Profile & {
  configured: boolean;
  status: {
    result: string;
    error?: string;
    checked_at: string;
    observed_address?: string;
    published_address?: string;
    updated_at?: string;
    retry_at?: string;
    requires_restart?: boolean;
  };
};
export type Panel = { revision: string; rows: Row[]; manual: boolean };
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function domain(raw: string) {
  return (
    typeof raw === "string" &&
    raw.length <= 253 &&
    raw.includes(".") &&
    raw.split(".").every((x) => label.test(x))
  );
}
function endpoint(raw: string, provider: boolean) {
  if (typeof raw !== "string" || raw.length > 260) return false;
  const match = /^https:\/\/([a-z0-9.-]+)(\/[a-z/]*)?$/.exec(raw);
  if (!match || !domain(match[1])) return false;
  const host = match[1];
  if (/^[0-9.]+$/.test(host)) {
    const parts = host.split(".").map(Number);
    const [a, b] = parts;
    if (
      parts.length !== 4 ||
      parts.some((x) => x > 255) ||
      parts.join(".") !== host ||
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    )
      return false;
  }
  return provider
    ? match[2] === "/nic/update"
    : !match[2] || match[2] === "/" || match[2] === "/ip";
}
function problem(p: Profile) {
  if (!label.test(p.id) || !domain(p.record))
    return "Check the profile ID and the full DNS name.";
  if (
    !endpoint(p.endpoint, true) ||
    (p.address_url && !endpoint(p.address_url, false))
  )
    return "Use HTTPS without credentials or a port. Use /nic/update for updates and / or /ip for address checks.";
  if (p.device === "lo" || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/.test(p.device))
    return "Check the outgoing interface.";
  if (p.provider === "dyndns2" && (p.type !== "A" || p.interval_seconds < 300))
    return "DynDNS2 needs A and at least 300 seconds.";
  if (
    !["dual", "dyndns2"].includes(p.provider) ||
    !["A", "AAAA"].includes(p.type) ||
    !Number.isInteger(p.interval_seconds) ||
    p.interval_seconds < 60 ||
    p.interval_seconds > 3600
  )
    return "Check the settings and try again.";
}
export function validateProfile(
  p: Profile,
  rows: Row[],
  current: Row | undefined,
  username: string,
  password: string,
) {
  const invalid = problem(p);
  if (invalid) return invalid;
  if (
    rows.some(
      (row) =>
        row.id !== current?.id &&
        (row.id === p.id || (row.record === p.record && row.type === p.type)),
    )
  )
    return "This record already exists.";
  const required =
    p.enabled && !(current?.configured && current.endpoint === p.endpoint);
  if (required || username || password) {
    const bytes = (value: string) => new TextEncoder().encode(value).length;
    if (
      !username ||
      !password ||
      bytes(username) > 128 ||
      bytes(password) > 512 ||
      username.includes(":") ||
      /[\r\n]/.test(username + password) ||
      (username + password).includes(String.fromCharCode(0))
    )
      return "Enter both provider credentials for this endpoint.";
  }
}
export function validPanel(p: Panel) {
  return (
    typeof p.revision === "string" &&
    /^[a-f0-9]{32}$/.test(p.revision) &&
    typeof p.manual === "boolean" &&
    Array.isArray(p.rows) &&
    p.rows.length <= 6 &&
    new Set(p.rows.map((x) => x.id)).size === p.rows.length &&
    p.rows.every(
      (r) =>
        typeof r.id === "string" &&
        typeof r.device === "string" &&
        typeof r.enabled === "boolean" &&
        typeof r.allow_private === "boolean" &&
        typeof r.configured === "boolean" &&
        typeof r.address_url === "string" &&
        typeof r.interface === "string" &&
        !problem(r) &&
        typeof r.status?.checked_at === "string" &&
        ["disabled", "pending", "error", "updated", "unchanged"].includes(
          r.status.result,
        ) &&
        [
          r.status.error,
          r.status.published_address,
          r.status.observed_address,
          r.status.updated_at,
          r.status.retry_at,
        ].every((x) => x === undefined || typeof x === "string"),
    )
  );
}
export function matches(
  row: Row | undefined,
  profile: Profile,
  configured: boolean,
) {
  return (
    !!row &&
    row.configured === configured &&
    (Object.keys(profile) as (keyof Profile)[]).every(
      (k) => profile[k] === row[k],
    )
  );
}
