import { describe, it, expect } from "vitest";
import { systemSnapshot, permitted, matchesSetting } from "./systemStatus";

const original = {
  api_version: "v1",
  agent_version: "v1",
  debian: "13",
  kernel: "6",
  hostname: "lab",
  uptime_seconds: 0,
  boot_id: "52abd450-0322-469e-94af-5f92c0b4ec1c",
  clock: "2026-03-04T20:01:00+03:00",
  zone: "UTC",
  ntp: false,
  synchronized: false,
  revision: "c".repeat(64),
  allowed: "",
  pending: false,
  rebooting: false,
  updates: null,
};
describe("system maintenance", () => {
  it("keeps unavailable counters distinct from zero", () => {
    expect(systemSnapshot(original).updates).toBeNull();
    expect(systemSnapshot({ ...original, updates: 0 }).updates).toBe(0);
    expect(permitted(original)).toBeNull();
  });
  it("fails closed on unrecognized or incomplete state", () => {
    for (const change of [
      { boot_id: "" },
      { revision: "d" },
      { allowed: "constructor" },
      { allowed: "restart" },
      { clock: "no" },
      { uptime_seconds: -1 },
      { updates: -1 },
      { pending: undefined },
      { ntp: 1 },
    ]) {
      expect(() =>
        systemSnapshot({ ...original, ...change } as typeof original),
      ).toThrow();
    }
  });
  it("blocks an outstanding permit when the router is busy", () => {
    const state = { ...original, allowed: "timezone" };
    expect(permitted(state)).toBe("timezone");
    expect(permitted({ ...state, pending: true })).toBeNull();
    expect(permitted({ ...state, rebooting: true })).toBeNull();
  });
  it("checks the setting named in the submitted permit", () => {
    expect(matchesSetting("hostname", "lab", original)).toBe(true);
    expect(matchesSetting("timezone", "GMT", original)).toBe(false);
    expect(matchesSetting("ntp", "yes", original)).toBe(false);
    expect(matchesSetting("ntp", "no", original)).toBe(true);
    expect(matchesSetting("reboot", "", original)).toBe(false);
  });
});
