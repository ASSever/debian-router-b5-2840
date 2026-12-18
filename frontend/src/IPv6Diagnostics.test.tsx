import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import FirewallPanel from "./FirewallPanel";
import RoutingPanel from "./RoutingPanel";

const snapshot = {
  config: { ipv6: null, routes: [] },
  ipv6_active: false,
  ipv6_diagnostics: {
    wan: "wan0",
    wan_addresses: ["2001:db8:20::2/64"],
    wan_defaults: [],
    lan_defaults: [],
    lan_prefixes: [],
    delegation: "not_requested",
    policy_rule: false,
    forwarding: false,
    ra_profile: false,
    firewall_table: false,
  },
};
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("shows missing routes and prefix without making firewall changes", async () => {
  const fetch = vi.fn<typeof globalThis.fetch>(async (path) =>
    Response.json(
      path === "/api/network/routing" ? snapshot : { enabled: false },
    ),
  );
  vi.stubGlobal("fetch", fetch);
  render(<FirewallPanel routing />);
  expect(await screen.findByText("2001:db8:20::2/64")).toBeVisible();
  expect(screen.getAllByText("No default route")).toHaveLength(2);
  expect(screen.getByText("No LAN prefix")).toBeVisible();
  expect(screen.getByText("Not requested by B5")).toBeVisible();
  expect(screen.queryByText("Apply routing temporarily")).toBeNull();
  expect(screen.queryByText(/dual.stack|matches the profile/i)).toBeNull();
  expect(fetch.mock.calls.map(([, init]) => init?.method ?? "GET")).toEqual([
    "GET",
    "GET",
  ]);
});

it("refreshes only the observations and removes stale information on failure", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(snapshot))
    .mockResolvedValueOnce(
      Response.json({
        ...snapshot,
        ipv6_diagnostics: {
          ...snapshot.ipv6_diagnostics,
          wan_defaults: null,
          lan_defaults: ["fe80::1"],
          lan_prefixes: ["2001:db8:30::/64"],
        },
      }),
    )
    .mockResolvedValueOnce(
      Response.json({ error: "unavailable" }, { status: 503 }),
    );
  vi.stubGlobal("fetch", fetch);
  render(<RoutingPanel readOnly={false} onPending={vi.fn()} />);
  fireEvent.click(await screen.findByLabelText("Enable static IPv6"));
  const address = screen.getByLabelText("WAN IPv6 address / prefix");
  fireEvent.change(address, { target: { value: "fd00::2/64" } });
  const refresh = screen.getByRole("button", {
    name: "Refresh IPv6 diagnostics",
  });
  fireEvent.click(refresh);
  expect(await screen.findByText("fe80::1")).toBeVisible();
  expect(screen.getByText("Unknown")).toBeVisible();
  expect(screen.getByText("2001:db8:30::/64")).toBeVisible();
  expect(address).toHaveValue("fd00::2/64");
  await waitFor(() => expect(refresh).toBeEnabled());
  fireEvent.click(refresh);
  expect(
    await screen.findByText("Could not refresh IPv6 diagnostics."),
  ).toBeVisible();
  expect(screen.queryByText("fe80::1")).toBeNull();
  expect(address).toHaveValue("fd00::2/64");
});

it("keeps the original form revision and submits auto without static addresses", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({
        ...snapshot,
        revision: "a".repeat(64),
        config: { ...snapshot.config, ipv6_auto: true },
        ipv6_diagnostics: {
          ...snapshot.ipv6_diagnostics,
          delegation: "delegated",
          segments: [
            {
              device: "router-lan.10",
              subnet_id: 1,
              local: "fd00:1:2:1::/64",
              ready: true,
            },
          ],
          lease: {
            prefix: "2001:db8:20::/56",
            preferred_seconds: 0,
            valid_seconds: 18,
          },
        },
      }),
    )
    .mockResolvedValueOnce(
      Response.json({ ...snapshot, revision: "b".repeat(64) }),
    )
    .mockResolvedValueOnce(
      Response.json({ error: "routing_revision_conflict" }, { status: 409 }),
    );
  vi.stubGlobal("fetch", fetch);
  render(<RoutingPanel readOnly={false} onPending={vi.fn()} />);
  expect(await screen.findByText("0 / 18")).toBeVisible();
  expect(screen.getByText("2001:db8:20::/56")).toBeVisible();
  expect(screen.getByText("router-lan.10 · ID 1")).toBeVisible();
  expect(screen.getByText("No delegated /64 · fd00:1:2:1::/64")).toBeVisible();
  fireEvent.click(screen.getByLabelText("Enable static IPv6"));
  const auto = screen.getByLabelText(
    /Automatic IPv6 on Ethernet, VLAN or PPPoE/,
  );
  expect(auto).not.toBeChecked();
  fireEvent.click(auto);
  fireEvent.click(screen.getByLabelText(/Generate local IPv6/));
  expect(screen.queryByLabelText("WAN IPv6 address / prefix")).toBeNull();
  fireEvent.click(screen.getByText("Refresh IPv6 diagnostics"));
  await screen.findByText("Not requested by B5");
  fireEvent.click(screen.getByText("Apply routing temporarily"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Routing settings changed",
  );
  expect(JSON.parse(fetch.mock.calls[2][1].body)).toEqual({
    revision: "a".repeat(64),
    ipv6_auto: true,
    ipv6_ula: true,
    ipv6: null,
    routes: [],
  });
});
