import { describe, expect, it } from "vitest";
import { newerStable, statusOf, samePackage, working } from "./updateStatus";

const idle = {
  current: "1.1.0-rc.12",
  phase: "idle",
  revision: "0".repeat(32),
  changed: 0,
};
const ready = {
  ...idle,
  phase: "ready" as const,
  available: "1.1.0",
  revision: "1".repeat(32),
  commit: "2".repeat(40),
  sha256: "3".repeat(64),
  changed: 1750000000,
};

describe("Signed application update", () => {
  it("accepts only newer stable targets, including the final release of a running RC", () => {
    expect(newerStable("0.1.0-step148-20260630-1355-r111", "1.0.0")).toBe(true);
    expect(newerStable("1.2.9", "1.2.10")).toBe(true);
    expect(newerStable(idle.current, ready.available)).toBe(true);
    for (const target of [
      "1.1.0-rc.13",
      "1.0.99",
      "v2.0.0",
      "2.01.0",
      "2.0.0+build",
      "bad",
    ])
      expect(newerStable(idle.current, target)).toBe(false);
    expect(newerStable("1.2.3", "1.2.3")).toBe(false);
  });
  it("validates the initial and legacy states without assuming a prepared package", () => {
    expect(statusOf(idle)).toEqual(idle);
    expect(
      statusOf({ ...idle, current: "0.1.0-step148-20260630-1355-r111" }),
    ).toBeDefined();
    expect(
      statusOf({ ...idle, phase: "current", available: idle.current }),
    ).toBeDefined();
    expect(statusOf(ready)).toEqual(ready);
    expect(working("activating")).toBe(true);
    expect(working("interrupted")).toBe(false);
  });
  it("rejects malformed or contradictory observations", () => {
    for (const patch of [
      { changed: 0 },
      { changed: null },
      { changed: 1.5 },
      { changed: 1e13 },
      { phase: "toString" },
      { notes: "x".repeat(401) },
      { revision: "x".repeat(32) },
      { available: "1.0.0" },
      { available: "1.1.0-rc.13" },
      { sha256: undefined },
      { commit: undefined },
      { commit: "f".repeat(39) },
      { sha256: "g".repeat(64) },
      { phase: "current" },
      { phase: "installed" },
      { phase: "installed", available: ready.current },
    ]) {
      expect(statusOf({ ...ready, ...patch })).toBeUndefined();
    }
    const installed = {
      ...ready,
      current: ready.available,
      revision: "4".repeat(32),
      phase: "installed" as const,
    };
    expect(statusOf(installed)).toBeDefined();
    expect(samePackage(ready, installed)).toBe(true);
    for (const key of ["commit", "sha256", "available"])
      expect(samePackage(ready, { ...installed, [key]: "changed" })).toBe(
        false,
      );
  });
});
