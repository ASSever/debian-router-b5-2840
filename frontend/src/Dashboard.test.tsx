import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router";

import { FailureReport } from "./AdministrationPanels";
import Dashboard from "./Dashboard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("offers a report download after administrator access and retries an error", async () => {
  const fetcher = vi
    .fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(
      Response.json({
        schema_version: 1,
        generated_at: "2026-10-01T10:00:00Z",
        partial: false,
        journal_status: "available",
        services: [],
        events: [],
        context: { changes: [], unavailable: false, revision: 1 },
      }),
    );
  vi.stubGlobal("fetch", fetcher);
  vi.stubGlobal(
    "URL",
    Object.assign(class extends URL {}, {
      createObjectURL: () => "blob:report",
      revokeObjectURL: vi.fn(),
    }),
  );
  const download = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    download(this.download, this.href);
  });

  render(<FailureReport />);
  const button = await screen.findByRole("button", {
    name: "Download failure report",
  });
  fireEvent.click(button);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "The failure report could not be downloaded.",
  );
  expect(download).not.toHaveBeenCalled();
  fireEvent.click(button);
  await screen.findByRole("button", { name: "Download failure report" });
  expect(fetcher.mock.calls[1][0]).toBe("/api/diagnostics/report");
  expect(download).toHaveBeenCalledWith(
    "router-failure-report.json",
    "blob:report",
  );
});

it("renders stored rates, blanks missing values and identifies stale measurements", async () => {
  const samples = [0, null, 2048].map((rx, index) => ({
    sampled_at: new Date(
      Date.UTC(2026, 10, 27, 9, 0, index * 30),
    ).toISOString(),
    traffic_available: true,
    interfaces: [
      { name: "enp2s0", rx_bytes_per_second: rx, tx_bytes_per_second: null },
    ],
    clients: [],
    lan_prefixes: [],
    system: {
      cpu_percent: 0,
      temperature_c: null,
      memory: null,
      disk: null,
      uptime_seconds: 90,
      wan: {
        name: "enp2s0",
        operational_state: "down",
        carrier: false,
        speed_mbps: null,
        addresses: [],
      },
      lan: null,
      wan_gateway: null,
      wan_dns: null,
      firewall_enabled: false,
      services: [{ unit: "debian-router-agent.service", state: "active" }],
    },
  }));
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path) => {
      if (path === "/api/dashboard/overview")
        return Response.json({
          stale: true,
          points: samples,
          version: "0.1.0",
          wan: {
            revision: 0,
            physical_device: "enp2s0",
            physical_carrier: false,
            protocol: "dhcp",
            state: "link_down",
            ipv4: {
              addresses: [],
              gateways: [],
              dns: [],
              default_route: false,
            },
            ipv6: {
              addresses: [],
              gateways: [],
              dns: [],
              default_route: false,
            },
          },
        });
      return new Response(null, { status: 503 });
    }),
  );
  render(
    <MemoryRouter>
      <Dashboard authorized sessionKey={0} health="online" />
    </MemoryRouter>,
  );
  const plot = await screen.findByRole("img", {
    name: "Interface traffic saved samples",
  });
  expect(plot.querySelectorAll(".dashboard-bar")).toHaveLength(2);
  expect(plot.querySelector('[data-rate="zero"]')).toHaveStyle({
    height: "2px",
  });
  expect(
    within(plot).getByTitle(/RX 0 B\/s.*TX Unavailable/),
  ).toBeInTheDocument();
  expect(
    within(plot).getByTitle(/RX Unavailable.*TX Unavailable/),
  ).toBeEmptyDOMElement();
  expect(screen.getByText(/Stale measurement/)).toBeInTheDocument();
  expect(screen.getByText("0 %")).toBeInTheDocument();
  const availability = screen.getByRole("region", {
    name: "Router availability",
  });
  expect(within(availability).getByText("API online")).toBeInTheDocument();
  expect(within(availability).getByText("No link")).toBeInTheDocument();
  expect(
    within(availability).getByText("DHCP · WAN link is down"),
  ).toBeInTheDocument();
  expect(within(availability).getByText("Internet down")).toBeInTheDocument();
  expect(
    within(availability).getByText("Current session reachable"),
  ).toBeInTheDocument();
  expect(within(availability).getByText("0.1.0")).toBeInTheDocument();
});

it("keeps a working link, broken DNS and unavailable measurements distinct", async () => {
  const now = "2026-01-01T10:00:00Z";
  const obs = { at: now, ttl_seconds: 60, fresh: true };
  const fetcher = vi.fn(async () =>
    Response.json({
      at: now,
      points: [],
      ports: { wan: { device: "enp1s0", carrier: true, speed_mbps: null } },
      sources: {
        metrics: {
          state: "unavailable",
          source: "metrics",
          fresh: false,
          ttl_seconds: 0,
        },
        dns: { ...obs, state: "failed", source: "monitor" },
        internet: { ...obs, state: "disabled", source: "monitor" },
        wan_link: { ...obs, state: "up", source: "sysfs" },
        services: { ...obs, state: "stale", source: "metrics", fresh: false },
      },
    }),
  );
  vi.stubGlobal("fetch", fetcher);
  render(
    <MemoryRouter>
      <Dashboard authorized sessionKey={7} health="online" />
    </MemoryRouter>,
  );
  const region = await screen.findByRole("region", {
    name: "Network observations",
  });
  const dns = within(region).getByRole("link", { name: "WAN DNS check" });
  expect(dns).toHaveAttribute("href", "/monitoring");
  dns.focus();
  expect(dns).toHaveFocus();
  const wan = within(region)
    .getByRole("link", { name: "WAN port" })
    .closest("div");
  expect(wan).toBeVisible();
  expect(wan).toHaveTextContent("Link detected");
  expect(region).toHaveTextContent("Speed unknown");
  expect(region).not.toHaveTextContent("0 Mbps");
  expect(region).toHaveTextContent("Check disabled");
  expect(dns.closest("div")).toHaveTextContent("Check failed");
  expect(screen.getByText(/Measurements unavailable/)).toBeVisible();
  expect(fetcher).toHaveBeenCalledExactlyOnceWith(
    "/api/dashboard/overview",
    expect.anything(),
  );
  fireEvent.click(within(region).getByText("Sources and freshness"));
  expect(region).toHaveTextContent("Valid for 60 s");
  expect(region).toHaveTextContent("Stale measurement");
});
