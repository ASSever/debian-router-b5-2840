export type Group = { name: string; members: number[]; selected: number };
export type Rule = {
  source?: string;
  network?: string;
  match: string;
  domain: string;
  target: string;
};
export type Profile = { default: string; groups: Group[]; rules: Rule[] };

function fields(value: unknown, keys: string[]) {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((k) => Object.hasOwn(value, k))
  );
}
function domainName(text: string) {
  return text.toLowerCase().replace(/\.$/, "");
}
function validDomain(text: unknown): text is string {
  if (typeof text !== "string") return false;
  const name = domainName(text);
  return (
    name.length <= 253 &&
    !/^\d+\.\d+\.\d+\.\d+$/.test(name) &&
    name
      .split(".")
      .every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  );
}
// Compare address bits without resolving a domain or consulting a DNS cache.
function bits(text: string): string | null {
  if (/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(text)) {
    const bytes = text.split(".").map(Number);
    return bytes.some((n) => n > 255)
      ? null
      : bytes.map((n) => n.toString(2).padStart(8, "0")).join("");
  }
  if (!text.includes(":") || !/^[\da-f:]+$/i.test(text)) return null;
  const parts = text.split("::");
  const side = (s: string) => (s ? s.split(":") : []);
  const left = side(parts[0]),
    right = side(parts[1] ?? "");
  const n = 8 - left.length - right.length;
  if (parts.length > 2 || (parts.length === 2 ? n < 1 : n !== 0)) return null;
  const words = [...left, ...Array<string>(n).fill("0"), ...right];
  if (words.some((w) => !w || w.length > 4)) return null;
  const value = words
    .map((w) => parseInt(w, 16).toString(2).padStart(16, "0"))
    .join("");
  return value.startsWith("0".repeat(80) + "1".repeat(16)) ? null : value;
}
function prefix(text: string, device = false) {
  if (typeof text !== "string") return null;
  const [addr, len, ...extra] = text.split("/");
  const address = bits(addr);
  if (!address || extra.length) return null;
  if (len === undefined) return device ? { address, n: address.length } : null;
  const n = Number(len);
  if (
    !/^(0|[1-9]\d{0,2})$/.test(len) ||
    n > address.length ||
    address.slice(n).includes("1")
  )
    return null;
  return { address, n };
}
function contains(range: string, addr: string, device = false) {
  const p = prefix(range, device),
    value = bits(addr);
  return (
    p &&
    value &&
    value.length === p.address.length &&
    value.startsWith(p.address.slice(0, p.n))
  );
}
export function validProfile(p: Profile, lines: number[]) {
  if (
    !fields(p, ["default", "groups", "rules"]) ||
    !Array.isArray(p.groups) ||
    !Array.isArray(p.rules) ||
    p.groups.length > 8 ||
    p.rules.length > 32
  )
    return false;
  const targets = new Set(["direct", "block"]);
  const members = new Set<number>();
  for (const g of p.groups) {
    if (
      !fields(g, ["name", "members", "selected"]) ||
      typeof g.name !== "string" ||
      !/^[a-z][a-z0-9-]{0,23}$/.test(g.name) ||
      targets.has("group:" + g.name) ||
      !Array.isArray(g.members) ||
      !g.members.includes(g.selected) ||
      g.members.length > 16 ||
      new Set(g.members).size !== g.members.length
    )
      return false;
    for (const n of g.members) {
      if (!lines.includes(n)) return false;
      members.add(n);
    }
    targets.add("group:" + g.name);
  }
  return (
    members.size <= 16 &&
    targets.has(p.default) &&
    p.rules.every(
      (r) =>
        r !== null &&
        typeof r === "object" &&
        fields(
          r,
          ["match", "domain", "target", "source", "network"].filter(
            (k) => !["source", "network"].includes(k) || Object.hasOwn(r, k),
          ),
        ) &&
        (r.match === "cidr"
          ? !!prefix(r.domain)
          : ["exact", "suffix"].includes(r.match) && validDomain(r.domain)) &&
        (r.source === undefined ||
          r.source === "" ||
          !!prefix(r.source, true)) &&
        (r.network === undefined || ["", "tcp", "udp"].includes(r.network)) &&
        targets.has(r.target),
    )
  );
}
export function preview(
  p: Profile,
  host: string,
  source = "127.0.0.1",
  network = "tcp",
) {
  if (!bits(source) || (!bits(host) && !validDomain(host))) return null;
  const name = domainName(host);
  const i = p.rules.findIndex(
    (r) =>
      (!r.source || contains(r.source, source, true)) &&
      (!r.network || r.network === network) &&
      (r.match === "cidr"
        ? !!contains(r.domain, host)
        : name === domainName(r.domain) ||
          (r.match === "suffix" && name.endsWith("." + domainName(r.domain)))),
  );
  return i < 0
    ? { index: 0, target: p.default }
    : { index: i + 1, target: p.rules[i].target };
}
export function renameGroup(p: Profile, index: number, name: string): Profile {
  const old = "group:" + p.groups[index].name;
  const rename = (target: string) =>
    target === old ? "group:" + name : target;
  return {
    default: rename(p.default),
    groups: p.groups.map((g, i) => (i === index ? { ...g, name } : g)),
    rules: p.rules.map((r) => ({ ...r, target: rename(r.target) })),
  };
}
