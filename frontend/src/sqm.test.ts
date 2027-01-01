import { describe, expect, it } from "vitest";
import { checkedStatus, trafficSample, validProfile } from "./sqm";
import type { Point } from "./Dashboard";

const client = {
  mac: "02:00:00:00:00:01",
  priority: "low",
  up_kbit: 128,
  down_kbit: 2500000,
};
const profile = {
  mode: "fq_codel",
  clients: [client],
  up_kbit: 256,
  down_kbit: 2500000,
  overhead: 128,
};
const state = {
  device: "wan0",
  lan: "lan0",
  revision: "a".repeat(64),
  available: false,
  active: true,
  cake: false,
  fq_codel: true,
  clients_available: false,
  peak_cpu_percent: null,
  profile,
};
describe("SQM", () => {
  it("validates the router's inclusive limits for each direction", () => {
    expect(validProfile(profile)).toBe(true);
    expect(
      validProfile({
        ...profile,
        overhead: 0,
        up_kbit: 2500000,
        down_kbit: 256,
        clients: undefined,
        mode: "cake",
      }),
    ).toBe(true);
    for (const patch of [
      { up_kbit: 255 },
      { down_kbit: 2500001 },
      { overhead: -1 },
      { overhead: 129 },
      { mode: "cake" },
      { mode: "other" },
      { clients: [] },
      { clients: [client, client] },
    ]) {
      expect(validProfile({ ...profile, ...patch })).toBe(false);
    }
    const clients = Array.from({ length: 9 }, (_, i) => ({
      ...client,
      mac: "02:00:00:00:01:0" + i,
    }));
    expect(validProfile({ ...profile, clients: clients.slice(0, 8) })).toBe(
      true,
    );
    expect(validProfile({ ...profile, clients })).toBe(false);
    for (const patch of [
      { mac: "00:00:00:00:00:00" },
      { mac: "01:00:00:00:00:01" },
      { mac: "02-00-00-00-00-01" },
      { priority: "auto" },
      { up_kbit: 127 },
      { up_kbit: 257 },
      { down_kbit: 129.5 },
    ]) {
      expect(
        validProfile({ ...profile, clients: [{ ...client, ...patch }] }),
      ).toBe(false);
    }
  });
  it("keeps a configured queue when the ownership check fails and rejects ambiguous replies", () => {
    expect(checkedStatus({ ...state, active: false }).profile).toEqual(profile);
    for (const patch of [
      { profile: undefined },
      { available: true },
      { revision: "a" },
      { clients_available: true },
      { device: "" },
      { lan: "wan0" },
      { peak_cpu_percent: 101 },
    ]) {
      expect(() => checkedStatus({ ...state, ...patch })).toThrow();
    }
  });
  it("matches the latest interface by name, reverses LAN and distinguishes zero from a gap", () => {
    const at = "2026-01-01T10:00:00Z";
    const row = {
      name: "lan0",
      rx_bytes_per_second: 125000,
      tx_bytes_per_second: 0,
    };
    const point = {
      sampled_at: at,
      traffic_available: true,
      interfaces: [row],
    } as Point;
    const history = { stale: false, points: [point] };
    expect(trafficSample(history, "lan0", true)).toEqual({
      at,
      up: 1000,
      down: 0,
    });
    expect(trafficSample(history, "lan0", false)).toEqual({
      at,
      up: 0,
      down: 1000,
    });
    expect(trafficSample(history, "wan0", false)).toBeNull();
    expect(trafficSample({ ...history, stale: true }, "lan0", true)).toBeNull();
    expect(
      trafficSample(
        { ...history, points: [point, { ...point, interfaces: [row, row] }] },
        "lan0",
        true,
      ),
    ).toBeNull();
    expect(
      trafficSample(
        {
          ...history,
          points: [
            { ...point, interfaces: [{ ...row, rx_bytes_per_second: null }] },
          ],
        },
        "lan0",
        true,
      )?.up,
    ).toBeNull();
  });
});
