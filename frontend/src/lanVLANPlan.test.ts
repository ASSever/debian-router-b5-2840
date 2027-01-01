import { describe, expect, it } from "vitest";
import {
  checkBridge,
  defaultSegment,
  parseTags,
  portOwners,
  type Bridge,
  type TagInput,
} from "./lanVLANPlan";

const guest = defaultSegment(10, "guest"),
  iot = defaultSegment(20, "iot");
function profile(): Bridge<TagInput> {
  return {
    members: ["eth1", "eth2"],
    stp: true,
    vlan: {
      segments: [guest, iot],
      ports: [
        { name: "eth1", pvid: 1, tagged: [10, 20] },
        { name: "eth2", pvid: 20, tagged: [] },
      ],
    },
  };
}
describe("bridge and isolated networks", () => {
  it("does not flatten the unbridged LAN or require tags on an ordinary bridge", () => {
    expect(checkBridge()).toEqual({ value: undefined });
    const ordinary = { members: ["eth0"], stp: false };
    expect(checkBridge(ordinary)).toEqual({ value: ordinary });
  });
  it("rejects self membership and repeated ports even with STP", () => {
    for (const members of [
      ["eth1", "br-router-lan"],
      ["eth1", "eth1"],
      ["lo"],
      [""],
      Array.from({ length: 9 }, (_, i) => "eth" + i),
    ])
      expect(checkBridge({ members, stp: true })).toMatchObject({
        issue: { field: "members" },
      });
  });
  it("retains port owners and converts only complete tag lists to numbers", () => {
    const bridge = profile();
    const vlan = bridge.vlan!;
    vlan.ports[0].tagged = "10, 20";
    expect(portOwners(vlan, 20)).toEqual(["eth1", "eth2"]);
    expect(checkBridge(bridge)).toEqual({ value: profile() });
    expect(vlan.ports[0].tagged).toBe("10, 20");
    for (const text of [
      "10,",
      "10,,20",
      "1e1",
      " 0xa",
      "010",
      "10.0",
      "1 0",
      "10;20",
    ])
      expect(parseTags(text)).toBeNull();
  });
  it("fails closed for missing, repeated and reserved tags and a lost native LAN", () => {
    for (const tag of ["", "10,10", "1,10", "10,30", "10,", "10,0"]) {
      const bridge = profile();
      bridge.vlan!.ports[0].tagged = tag;
      expect(checkBridge(bridge)).toHaveProperty("issue");
    }
    const bridge = profile();
    const ports = bridge.vlan!.ports;
    ports[1].pvid = 0;
    expect(checkBridge(bridge)).toMatchObject({ issue: { field: "tags-1" } });
    ports[1].tagged = "20";
    expect(checkBridge(bridge)).toHaveProperty("value");
    ports[0].pvid = 0;
    expect(checkBridge(bridge)).toMatchObject({ issue: { field: "pvid-0" } });
    ports[0].pvid = 10;
    expect(checkBridge(bridge)).toMatchObject({ issue: { field: "tags-0" } });
  });
  it("validates the segment ID and pool before a request", () => {
    const bridge = profile();
    const list = bridge.vlan!.segments;
    for (const vid of [1, 10, 4095, 3.5]) {
      list[1] = { ...iot, vid };
      expect(checkBridge(bridge)).toMatchObject({
        issue: { field: "vlan-1-vid" },
      });
    }
    list[1] = { ...iot, pool_start: iot.address.split("/")[0] };
    expect(checkBridge(bridge)).toMatchObject({
      issue: { field: "vlan-1-pool_start" },
    });
    list[1] = { ...iot, address: "192.0.2.1/33" };
    expect(checkBridge(bridge)).toMatchObject({
      issue: { field: "vlan-1-address" },
    });
  });
});
