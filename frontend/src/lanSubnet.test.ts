import { expect, it } from "vitest";
import { planSubnet } from "./lanSubnet";

const values = {
  gateway: "192.0.2.1",
  mask: "255.255.255.0",
  pool_start: "192.0.2.8",
  pool_end: "192.0.2.25",
};
it("calculates an inclusive DHCP range with dotted masks and unsigned IPv4", () => {
  expect(planSubnet(values)).toEqual({
    subnet: "192.0.2.0/24",
    size: 18,
    address: "192.0.2.1/24",
  });
  expect(
    planSubnet({
      ...values,
      mask: "30",
      pool_start: "192.0.2.2",
      pool_end: "192.0.2.2",
    }),
  ).toMatchObject({ size: 1 });
  expect(planSubnet({ ...values, mask: "1" })).toMatchObject({
    subnet: "128.0.0.0/1",
  });
});
it("links invalid pool, gateway and mask values to their field", () => {
  for (const mask of [
    "0",
    "31",
    "32",
    "01",
    "foo",
    "255.0.255.0",
    "255.255.255.255",
  ])
    expect(planSubnet({ ...values, mask })).toMatchObject({
      issue: { field: "mask" },
    });
  for (const gateway of [
    "192.0.2.255",
    "192.0.2.0",
    "127.0.0.1",
    "169.254.0.1",
    "192.000.2.1",
  ])
    expect(planSubnet({ ...values, gateway })).toMatchObject({
      issue: { field: "gateway" },
    });
  for (const pool_start of [
    "192.0.2.1",
    "192.0.2.0",
    "192.0.2.256",
    "198.51.100.1",
  ])
    expect(planSubnet({ ...values, pool_start })).toMatchObject({
      issue: { field: "pool_start" },
    });
  for (const pool_end of ["192.0.2.5", "192.0.2.255", "192.0.3.8"])
    expect(planSubnet({ ...values, pool_end })).toMatchObject({
      issue: { field: "pool_end" },
    });
  expect(planSubnet(values, "192.0.2.10")).toMatchObject({
    issue: { field: "advertised" },
  });
  expect(planSubnet({ ...values, gateway: "192.0.2.14" })).toMatchObject({
    issue: { field: "pool_start" },
  });
});
