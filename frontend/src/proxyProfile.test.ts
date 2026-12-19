import { it, expect } from "vitest";
import { validProfile, preview, renameGroup } from "./proxyProfile";
const group = { name: "pool", members: [1, 3], selected: 3 };
const rule = { domain: "example.org", match: "suffix", target: "group:pool" };
const p = { default: "group:pool", groups: [group], rules: [rule] };
it("rejects unavailable members, wrong targets, invalid domains and oversized drafts", () => {
  expect(validProfile(p, [1, 3])).toBe(true);
  expect(validProfile(p, [1])).toBe(false);
  for (const patch of [
    { groups: [group, group] },
    { groups: [{ ...group, selected: 2 }] },
    { default: "group:unknown" },
    { rules: Array(33).fill(rule) },
    { rules: [{ ...rule, domain: "127.0.0.1" }] },
    { rules: [{ ...rule, target: "other" }] },
  ])
    expect(validProfile({ ...p, ...patch }, [1, 3])).toBe(false);
});
it("rewrites references on rename and respects domain boundaries", () => {
  const next = renameGroup(p, 0, "new");
  expect(next.default).toBe("group:new");
  expect(preview(next, "www.example.org")).toEqual({
    index: 1,
    target: "group:new",
  });
  expect(preview(next, "notexample.org")?.index).toBe(0);
});

it("explains address, zone, transport and name without inferring an IP alias", () => {
  const rules = [
    { ...rule, source: "127.0.0.2", network: "tcp" },
    {
      domain: "2001:db8::/32",
      match: "cidr",
      source: "127.0.0.0/8",
      target: "direct",
    },
  ];
  const policy = { ...p, default: "block", rules };
  expect(validProfile(policy, [1, 3])).toBe(true);
  expect(preview(policy, "site.example.org", "127.0.0.2", "tcp")?.index).toBe(
    1,
  );
  expect(preview(policy, "site.example.org", "127.0.0.2", "udp")?.target).toBe(
    "block",
  );
  expect(preview(policy, "2001:db8::10")?.index).toBe(2);
  expect(preview(policy, "2001:db9::1")?.target).toBe("block");
  expect(preview(policy, "2001:db8::1", "10.0.0.1")?.index).toBe(0);
  expect(
    validProfile(
      { ...p, rules: [{ ...rules[1], domain: "192.0.2.1/24" }] },
      [1, 3],
    ),
  ).toBe(false);
});
