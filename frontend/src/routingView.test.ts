import { it, expect } from "vitest";
import type { Status } from "./RoutingPanel";
import type { PathPolicy } from "./PathPolicies";
import { checkRouting, routeIssue, routingReady } from "./routingView";

const t = (s: string) => s;
const route = { destination: "203.0.113.0/24", gateway: "192.0.2.1" };
const port = { device: "enp9s0", device_id: "port-" + "a".repeat(32) };
const config = {
  routes: [],
  ipv6: null,
  backup_wan: { ...port, address: "198.51.100.2/24", gateway: "198.51.100.1" },
};
const status: Status = { config, revision: "b".repeat(64), ipv6_active: false };
it("checks reserved metrics, families, IPv6 prerequisites and byte limits before applying", () => {
  for (const metric of [11, 12, 32767])
    expect(routeIssue(t, [{ ...route, metric }], [], false, false)).toMatch(
      /reserved/,
    );
  expect(
    routeIssue(t, [{ ...route, comment: "ю".repeat(49) }], [], false, false),
  ).toMatch(/UTF-8/);
  expect(
    routeIssue(
      t,
      [{ ...route, comment: "ю".repeat(48), metric: 26 }],
      [],
      false,
      false,
    ),
  ).toBe("");
  const v6 = { ...route, destination: "2001:db8:1::/64" };
  expect(routeIssue(t, [v6], [], true, false)).toMatch(/family/);
  expect(
    routeIssue(t, [{ ...v6, gateway: "2001:db8::1" }], [], false, true),
  ).toMatch(/static IPv6/);
});
it("binds the backup to the discovered identity and rejects incompatible profiles", () => {
  expect(
    routeIssue(t, [], [], false, false, port, [
      { ...port, device_id: "port-" + "b".repeat(32) },
    ]),
  ).toMatch(/identity/);
  const rule: PathPolicy = {
    priority: 10,
    destination: route.destination,
    segment: "lan",
    protocol: "any",
    path: "direct",
  };
  expect(routeIssue(t, [], [rule, rule], false, false)).toMatch(/priority/);
  expect(routeIssue(t, [], [], false, false, port, [port])).toBe("");
  for (const combo of [
    [[], [], true, false],
    [[], [], false, true],
    [[route], [], false, false],
    [[], [rule], false, false],
  ] as const) {
    expect(
      routeIssue(t, [...combo[0]], [...combo[1]], combo[2], combo[3], port, [
        port,
      ]),
    ).toMatch(/Backup WAN/);
  }
});
it("does not accept an unknown or failed spare and rejects malformed snapshots", () => {
  expect(routingReady(status)).toBe(false);
  const observed = {
    active: "primary",
    primary: "ok",
    secondary: "ok",
    recovery: 3,
  } as const;
  expect(routingReady({ ...status, backup_status: observed })).toBe(true);
  expect(
    routingReady({
      ...status,
      backup_status: { ...observed, secondary: "dns" },
    }),
  ).toBe(false);
  expect(
    routingReady({
      ...status,
      backup_status: { ...observed, active: "offline" },
    }),
  ).toBe(false);
  for (const patch of [
    { config: { ...config, routes: [null] } },
    { observed_routes: [{}] },
    { backup_ports: [port, port] },
    { ipv6_diagnostics: { segments: [null] } },
    { path_status: [{ selected: "wrong" }] },
  ]) {
    expect(() => checkRouting({ ...status, ...patch } as Status)).toThrow();
  }
  expect(() => checkRouting(status)).not.toThrow();
});

it("waits for the static path while leaving delegated prefixes to the agent", () => {
  const ipv6 = {
    wan_address: "2001:db8:2::1/64",
    wan_gateway: "2001:db8:2::2",
    lan_prefix: "2001:db8:1::/64",
  };
  const v6 = { ...status, config: { routes: [], ipv6 } };
  expect(routingReady(v6)).toBe(false);
  expect(routingReady({ ...v6, ipv6_active: true })).toBe(true);
  expect(
    routingReady({
      ...v6,
      config: { routes: [], ipv6: null, ipv6_auto: true },
    }),
  ).toBe(true);
});
