import { expect, it } from "vitest";
import { forwardLimits } from "./forwardLimits";
import type { Translate } from "./locale";

const t: Translate = (key, values) => key + JSON.stringify(values);
const tcp = {
  id: 0,
  protocol: "tcp",
  enabled: false,
  wan_port: 40100,
  wan_end: 40163,
  lan_address: "192.0.2.31",
  lan_port: 65472,
  sourceText: "",
} as const;
const udp = { ...tcp, id: 1, protocol: "udp" } as const;
it("counts both protocols inclusively and preserves TCP/UDP independence", () => {
  expect(forwardLimits([tcp, udp], t)).toBe("");
  expect(forwardLimits([{ ...tcp, protocol: "tcp+udp" }], t)).toBe("");
  expect(
    forwardLimits(
      [{ ...tcp, protocol: "tcp+udp", lan_port: 80, wan_end: 40164 }],
      t,
    ),
  ).toContain("128");
  expect(forwardLimits([{ ...tcp, lan_port: 65473 }], t)).toContain("65535");
});
it("flags a disabled range sharing the last port even with another source", () => {
  expect(
    forwardLimits(
      [
        udp,
        {
          ...tcp,
          protocol: "tcp+udp",
          wan_port: 40163,
          wan_end: 0,
          sourceText: "192.0.2.3",
        },
      ],
      t,
    ),
  ).toContain("UDP 40163");
  expect(forwardLimits([tcp, { ...tcp, wan_port: 40164, wan_end: 0 }], t)).toBe(
    "",
  );
});
