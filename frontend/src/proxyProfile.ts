export type Group = { name: string; members: number[]; selected: number };
export type Rule = { match: string; domain: string; target: string };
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
        fields(r, ["match", "domain", "target"]) &&
        ["exact", "suffix"].includes(r.match) &&
        validDomain(r.domain) &&
        targets.has(r.target),
    )
  );
}
export function preview(p: Profile, host: string) {
  if (!validDomain(host)) return null;
  const name = domainName(host);
  const i = p.rules.findIndex(
    (r) =>
      name === domainName(r.domain) ||
      (r.match === "suffix" && name.endsWith("." + domainName(r.domain))),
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
