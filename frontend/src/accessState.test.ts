import { it, expect } from "vitest";
import {
  inventory,
  matchesInventory,
  certificate,
  matchesTrial,
  availableTrials,
  validLimits,
} from "./accessState";
const row = {
  id: "a".repeat(32),
  current: true,
  seen: 0,
  created: 110,
  limit: 350,
  expires: 340,
};
const peer = { ...row, current: false, id: "b".repeat(32) };
const before = {
  revision: "c".repeat(64),
  sessions: [row, peer],
  policy: { idle: 20, absolute: 60 },
};
const original = {
  revision: before.revision,
  expires: "2030-01-01T10:00:00Z",
  expired: false,
  invalid: false,
  original: true,
  staged: "e".repeat(64),
  fingerprint: "a".repeat(64),
  name: "router.home.arpa",
  https443: false,
  https8443: true,
  ipv6: false,
};
const trial = {
  ...original,
  original: false,
  fingerprint: original.staged,
  deadline: "2026-01-01T08:02:00Z",
  revision: "f".repeat(64),
};
it("accepts a legacy session without activity and requires one current entry", () => {
  expect(inventory(before)).toEqual(before);
  for (const sessions of [
    [peer],
    [row, row],
    [row, { ...peer, current: true }],
    [row, { ...peer, id: row.id }],
    [row, { ...peer, expires: 500 }],
  ])
    expect(() => inventory({ ...before, sessions })).toThrow();
});
it("checks target removal while retaining this browser and the limits", () => {
  expect(
    matchesInventory(before, { ...before, sessions: [row] }, peer.id),
  ).toBe(true);
  expect(matchesInventory(before, before, peer.id)).toBe(false);
  expect(
    matchesInventory(
      before,
      { ...before, sessions: [{ ...peer, current: true }] },
      "others",
    ),
  ).toBe(false);
  expect(
    matchesInventory(before, before, "policy", { idle: 1, absolute: 720 }),
  ).toBe(false);
  expect(validLimits({ idle: 1, absolute: 720 })).toBe(true);
  expect(validLimits({ idle: 9, absolute: 5 })).toBe(false);
});
it("checks both the TLS action and the resulting fingerprint", () => {
  expect(availableTrials(certificate(original))).toEqual(["import"]);
  expect(availableTrials(certificate(trial))).toEqual(["cancel", "confirm"]);
  expect(matchesTrial(original, trial, "import")).toBe(true);
  expect(matchesTrial(trial, original, "cancel")).toBe(true);
  expect(matchesTrial(trial, original, "confirm")).toBe(false);
  expect(
    matchesTrial(
      trial,
      { ...trial, deadline: undefined, revision: "d".repeat(64) },
      "confirm",
    ),
  ).toBe(true);
  expect(() => certificate({ ...trial, deadline: "unknown" })).toThrow();
  expect(() =>
    certificate({ ...trial, staged: "not-a-fingerprint" }),
  ).toThrow();
});
