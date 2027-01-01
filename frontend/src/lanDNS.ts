export const endpoint = "/api/network/lan/dns";
export const modes = {
  udp: "UDP + TCP",
  tcp: "TCP",
  dot: "DoT · TLS 853",
  doh: "DoH · HTTPS 443 /dns-query",
};
type Rule = {
  suffix: string;
  server: string;
  segment?: string;
  hostname?: string;
};
type Filter = {
  allow: string[] | null;
  block: string[];
  scopes: string[] | null;
};
type Resolver = {
  transport: keyof typeof modes;
  fallback: "closed" | "plaintext" | "secondary";
  hostname?: string;
  filter?: Filter;
  dnssec?: boolean;
  rules?: Rule[];
};
export type DNSConfig = {
  resolver?: Resolver;
  primary: string;
  backup: string;
  router_only: boolean;
  records: { name: string; address: string }[];
};
export type DNSStatus = {
  blocked: number;
  forwarded: number;
  revision: string;
  health?: string;
  config: DNSConfig;
  managed: boolean;
};
export function encrypted(mode: string) {
  return mode === "dot" || mode === "doh";
}
export function dnsDraft(c: DNSConfig) {
  const r = c.resolver;
  return {
    transport: r?.transport ?? "",
    fallback: r?.fallback ?? "closed",
    hostname: r?.hostname ?? "",
    primary: c.primary,
    backup: c.backup,
    dnssec: !!r?.dnssec,
    split:
      r?.rules
        ?.map((x) =>
          [x.suffix, x.server, x.segment ?? "-", x.hostname ?? ""]
            .join(" ")
            .trim(),
        )
        .join("\n") ?? "",
    filter: !!r?.filter,
    allow: r?.filter?.allow?.join("\n") ?? "",
    block: r?.filter?.block?.join("\n") ?? "",
    scopes: r?.filter?.scopes?.join("\n") ?? "",
    routerOnly: c.router_only,
    records: c.records.map((x) => x.name + " " + x.address).join("\n"),
  };
}
export type DNSDraft = ReturnType<typeof dnsDraft>;
export type Issue = { field: keyof DNSDraft; message: string };

function lines(value: string) {
  return value
    .split("\n")
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
}
function hostname(value: string) {
  return (
    value.length <= 253 &&
    value.includes(".") &&
    !value.endsWith(".localhost") &&
    !/^\d+\.\d+\.\d+\.\d+$/.test(value) &&
    value
      .split(".")
      .every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))
  );
}
function numeric(value: string) {
  if (value.includes(":")) {
    if (!/^[a-f0-9.:]+$/i.test(value)) return false;
    try {
      return !!new URL("http://[" + value + "]").hostname;
    } catch {
      return false;
    }
  }
  return (
    value.split(".").length === 4 &&
    value
      .split(".")
      .every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255)
  );
}
export function importedNames(names: unknown): names is string[] {
  return (
    Array.isArray(names) &&
    names.length > 0 &&
    names.length <= 4096 &&
    new Set(names).size === names.length &&
    names.every((x) => typeof x === "string" && hostname(x)) &&
    names.join("\n").length < 131072
  );
}
export function validSource(source: string, sha: string) {
  try {
    const u = new URL(source);
    return (
      /^https:\/\//i.test(source) &&
      u.protocol === "https:" &&
      !!u.hostname &&
      !u.username &&
      !u.password &&
      !u.port &&
      !/[?#\s]/.test(source) &&
      /^[a-f0-9]{64}$/i.test(sha)
    );
  } catch {
    return false;
  }
}
export function checkDNS(
  d: DNSDraft,
): { issue: Issue } | { config: DNSConfig } {
  const issue = (field: Issue["field"], message: string) => ({
    issue: { field, message },
  });
  const { transport, fallback } = d;
  const secure = encrypted(transport);
  const primary = d.primary.trim(),
    backup = d.backup.trim();
  if ((!!transport || !!backup || !!primary) && !numeric(primary))
    return issue("primary", "Enter the numeric IP of the primary DNS server.");
  if (transport && fallback === "closed" && backup)
    return issue(
      "backup",
      "Remove the backup IP or explicitly allow a fallback.",
    );
  if (
    (backup || (transport && fallback !== "closed")) &&
    (!numeric(backup) || primary === backup)
  )
    return issue("backup", "Enter a different numeric backup IP.");
  const records: DNSConfig["records"] = [];
  for (const text of lines(d.records)) {
    const fields = text.split(/\s+/);
    if (fields.length !== 2 || records.length >= 24)
      return issue("records", "Enter one DNS name and address per line.");
    records.push({ name: fields[0].replace(/\.$/, ""), address: fields[1] });
  }
  const config: DNSConfig = {
    primary,
    backup,
    router_only: d.routerOnly,
    records,
  };
  if (!transport) return { config };
  if (
    !Object.hasOwn(modes, transport) ||
    !["closed", secure ? "plaintext" : "secondary"].includes(fallback)
  )
    return issue("fallback", "Check the fallback policy for this transport.");
  const tlsName = d.hostname.trim().toLowerCase();
  if (secure && !hostname(tlsName))
    return issue("hostname", "Enter the DNS name on the server certificate.");
  const rules: Rule[] = [];
  for (const line of lines(d.split)) {
    const [suffix, server, segment, host, extra] = line.split(/\s+/);
    if (
      rules.length === 16 ||
      !server ||
      !numeric(server) ||
      extra ||
      secure !== !!host ||
      !hostname(suffix) ||
      (host && !hostname(host))
    )
      return issue("split", "Check split DNS rules.");
    rules.push({
      suffix,
      server,
      ...(segment && segment !== "-" && { segment }),
      ...(host && { hostname: host }),
    });
  }
  const resolver: Resolver = {
    transport: transport as Resolver["transport"],
    fallback,
    ...(secure && { hostname: tlsName }),
    ...(d.dnssec && { dnssec: true }),
    ...(rules.length > 0 && { rules }),
  };
  if (d.filter) {
    const block = lines(d.block),
      allow = lines(d.allow),
      scopes = lines(d.scopes);
    if (!importedNames(block))
      return issue(
        "block",
        "Enter 1 to 4096 distinct domain names, up to 128 KiB.",
      );
    if (allow.length && !importedNames(allow))
      return issue("allow", "Check exception names, duplicates and list size.");
    if (scopes.length > 32)
      return issue("scopes", "Use up to 32 source networks.");
    resolver.filter = { block, allow, scopes };
  }
  return { config: { ...config, resolver } };
}
export function validDNS(s: DNSStatus) {
  const c = s?.config,
    r = c?.resolver;
  if (
    !c ||
    typeof s.managed !== "boolean" ||
    typeof s.revision !== "string" ||
    !/^[a-f0-9]{64}$/.test(s.revision) ||
    !Number.isSafeInteger(s.blocked) ||
    s.blocked < 0 ||
    !Number.isSafeInteger(s.forwarded) ||
    s.forwarded < 0 ||
    typeof c.primary !== "string" ||
    typeof c.backup !== "string" ||
    typeof c.router_only !== "boolean" ||
    !Array.isArray(c.records) ||
    !c.records.every(
      (x) => typeof x?.name === "string" && typeof x.address === "string",
    )
  )
    return false;
  if (!r) return r === undefined;
  const list = (a: unknown) =>
    Array.isArray(a) && a.every((x) => typeof x === "string");
  const optional = (x: unknown) => x === undefined || typeof x === "string";
  const f = r.filter;
  return (
    Object.hasOwn(modes, r.transport) &&
    ["closed", encrypted(r.transport) ? "plaintext" : "secondary"].includes(
      r.fallback,
    ) &&
    !!c.primary &&
    (r.fallback === "closed") === !c.backup &&
    optional(r.hostname) &&
    !!r.hostname === encrypted(r.transport) &&
    (r.dnssec === undefined || typeof r.dnssec === "boolean") &&
    (r.rules === undefined ||
      (Array.isArray(r.rules) &&
        r.rules.every(
          (x) =>
            typeof x?.suffix === "string" &&
            typeof x.server === "string" &&
            optional(x.segment) &&
            optional(x.hostname),
        ))) &&
    (f === undefined ||
      (!!f &&
        list(f.block) &&
        (f.allow === null || list(f.allow)) &&
        (f.scopes === null || list(f.scopes)))) &&
    [
      "idle",
      "primary",
      "secondary",
      "blocked",
      "failed",
      "unavailable",
    ].includes(s.health ?? "")
  );
}
