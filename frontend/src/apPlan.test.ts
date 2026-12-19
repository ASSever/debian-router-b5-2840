import { describe, it, expect } from "vitest";
import { matchesPort, portNetworks, type RouterPlan } from "./apPlan";
import { defaultSegment } from "./lanVLANPlan";

const port = {
  name: "lan0",
  pvid: 1,
  tagged: [10, 20],
  ready: true,
  forwarding: true,
};
const config = {
  address: "192.0.2.1/24",
  pool_start: "192.0.2.2",
  pool_end: "192.0.2.3",
  dhcp: { enabled: true, dns: ["192.0.2.5"], gateway: "192.0.2.4" },
};
const plan: RouterPlan = {
  managed: true,
  config: {
    ...config,
    bridge: {
      vlan: {
        ports: [port],
        segments: [defaultSegment(10, "guest"), defaultSegment(20, "iot")],
      },
    },
  },
};
describe("External AP", () => {
  it("keeps the native DHCP overrides and distinct tagged zones", () => {
    const nets = portNetworks(plan, port);
    expect(nets.map((n) => [n.zone, n.tagged, n.role])).toEqual([
      ["lan", false, undefined],
      ["vlan-10", true, "guest"],
      ["vlan-20", true, "iot"],
    ]);
    expect(nets[0]).toMatchObject({ gateway: "192.0.2.4", dns: "192.0.2.5" });
    expect(nets[1].dns).toBe(nets[1].gateway);
    expect(
      portNetworks(plan, { ...port, pvid: 20, tagged: null })[0],
    ).toMatchObject({ tagged: false, role: "iot" });
    expect(portNetworks(plan, { ...port, pvid: 0 })).toHaveLength(2);
    expect(
      portNetworks(
        { managed: true, config },
        { ...port, pvid: 0, tagged: null },
      )[0].vid,
    ).toBeNull();
  });
  it("checks complete, non-overlapping tag sets and the PVID", () => {
    expect(matchesPort(port, "trunk", "1", "20, 10")).toBe(true);
    for (const tags of [
      "",
      "10",
      "1,10",
      "10,10",
      "10,20,",
      "10,20,30",
      "10,020",
      "1e1,20",
      "0,4095",
    ]) {
      expect(matchesPort(port, "trunk", "1", tags)).toBe(false);
    }
    expect(matchesPort(port, "access", "1", "10,20")).toBe(false);
    expect(matchesPort(port, "trunk", "10", "10,20")).toBe(false);
    expect(
      matchesPort({ ...port, pvid: 20, tagged: null }, "access", "20", ""),
    ).toBe(true);
    expect(matchesPort({ ...port, pvid: 0 }, "trunk", "0", "10,20")).toBe(true);
  });
});
