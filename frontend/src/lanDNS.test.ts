import { describe, expect, it } from "vitest";
import {
  checkDNS,
  dnsDraft,
  validDNS,
  importedNames,
  validSource,
  type DNSConfig,
} from "./lanDNS";

const profile: DNSConfig = {
  primary: "192.0.2.53",
  backup: "",
  router_only: true,
  records: [{ name: "nas.home.arpa", address: "192.0.2.12" }],
  resolver: {
    transport: "dot",
    hostname: "dns.example.test",
    fallback: "closed",
    dnssec: true,
    filter: {
      block: ["deny.test"],
      allow: ["ok.deny.test"],
      scopes: ["192.0.2.0/24"],
    },
    rules: [
      {
        suffix: "corp.test",
        server: "2001:db8::53",
        hostname: "corp.example.test",
      },
    ],
  },
};
const draft = dnsDraft(profile);
const snapshot = {
  managed: true,
  revision: "a".repeat(64),
  forwarded: 1,
  blocked: 2,
  config: profile,
  health: "primary",
};

describe("LAN DNS", () => {
  it("round-trips the saved encrypted profile, split rules and scoped exceptions", () => {
    expect(validDNS(snapshot)).toBe(true);
    expect(checkDNS(draft)).toEqual({ config: profile });
    expect(checkDNS({ ...draft, transport: "", backup: "192.0.2.54" })).toEqual(
      {
        config: {
          primary: profile.primary,
          backup: "192.0.2.54",
          router_only: true,
          records: profile.records,
        },
      },
    );
  });
  it("requires explicit plaintext fallback for encrypted requests", () => {
    for (const transport of ["dot", "doh"]) {
      const secure = { ...draft, transport, backup: "192.0.2.54" };
      expect(checkDNS(secure)).toMatchObject({ issue: { field: "backup" } });
      expect(checkDNS({ ...secure, fallback: "secondary" })).toMatchObject({
        issue: { field: "fallback" },
      });
      expect(checkDNS({ ...secure, fallback: "plaintext" })).toMatchObject({
        config: {
          backup: "192.0.2.54",
          resolver: { transport, fallback: "plaintext" },
        },
      });
    }
  });
  it("refuses an implicit switch, missing secondary and the primary reused as secondary", () => {
    const tcp = {
      ...draft,
      transport: "tcp",
      split: "corp.test 2001:db8::53 -",
      fallback: "secondary" as const,
    };
    for (const backup of ["", tcp.primary])
      expect(checkDNS({ ...tcp, backup })).toMatchObject({
        issue: { field: "backup" },
      });
    expect(
      checkDNS({ ...tcp, backup: "192.0.2.54", fallback: "plaintext" }),
    ).toMatchObject({ issue: { field: "fallback" } });
    const result = checkDNS({ ...tcp, backup: "192.0.2.54" });
    expect(result).toHaveProperty("config.resolver.transport", "tcp");
    expect(result).not.toHaveProperty("config.resolver.hostname");
  });
  it("associates invalid entries with their editor", () => {
    for (const [field, value] of Object.entries({
      primary: "dns.example.test",
      hostname: "192.0.2.5",
      split: "internal.test 192.0.2.54 -",
      block: "a.test\nA.test",
      scopes: "192.0.2.0/24\n".repeat(33),
      records: "missing-address",
    })) {
      expect(checkDNS({ ...draft, [field]: value })).toMatchObject({
        issue: { field },
      });
    }
  });
  it("rejects malformed, duplicate or untrusted list input", () => {
    const sha = "a".repeat(64);
    expect(validSource("https://lists.example.test/block", sha)).toBe(true);
    for (const bad of [
      "http://lists.example.test/",
      "https://lists.example.test/?a",
      "https://lists.example.test/#a",
      "https://lists.example.test:8443/",
    ])
      expect(validSource(bad, sha)).toBe(false);
    expect(validSource("https://lists.example.test/", "z".repeat(64))).toBe(
      false,
    );
    for (const value of [
      null,
      {},
      [],
      [null],
      ["invalid"],
      ["list.test", "list.test"],
      ["a.test", "*.test"],
    ])
      expect(importedNames(value)).toBe(false);
    expect(importedNames(["one.test", "two.test"])).toBe(true);
  });
  it("blocks partial or unrecognized router replies", () => {
    for (const value of [
      { ...snapshot, revision: "" },
      { ...snapshot, managed: undefined },
      { ...snapshot, config: { ...profile, backup: "192.0.2.54" } },
      { ...snapshot, health: "private" },
      {
        ...snapshot,
        config: {
          ...profile,
          resolver: { ...profile.resolver, transport: "other" },
        },
      },
    ])
      expect(validDNS(value as typeof snapshot)).toBe(false);
  });
});
