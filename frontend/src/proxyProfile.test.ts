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
