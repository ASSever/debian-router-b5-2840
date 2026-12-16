import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import DHCPLeasesPanel from "./DHCPLeasesPanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("filters expired leases, searches clients and sorts IPv4 addresses numerically", async () => {
  const observed = 1700000000;
  const snapshot = {
    observed_at: new Date(observed * 1000).toISOString(),
    source_updated_at: new Date(observed * 1000).toISOString(),
    skipped_rows: 0,
    entries: [
      {
        address: "192.0.2.100",
        mac: "02:00:00:00:00:01",
        hostname: "printer",
        expires_at: null,
      },
      {
        address: "192.0.2.20",
        mac: "02:00:00:00:00:02",
        hostname: "workstation",
        expires_at: observed + 600,
      },
      {
        address: "192.0.2.10",
        mac: "02:00:00:00:00:03",
        hostname: "expired-host",
        expires_at: observed - 1,
      },
    ],
  };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(new Response(JSON.stringify(snapshot))),
  );
  render(<DHCPLeasesPanel />);
  const table = await screen.findByRole("table", {
    name: "Active DHCP leases",
  });
  const addresses = () =>
    within(table)
      .getAllByRole("row")
      .slice(1)
      .map((row) => within(row).getAllByRole("cell")[0].textContent);
  expect(addresses()).toEqual(["192.0.2.20", "192.0.2.100"]);
  expect(screen.queryByText("expired-host")).not.toBeInTheDocument();
  expect(screen.getByText("Unlimited lease")).toBeVisible();
  expect(screen.getByText(/Device connectivity is not checked/)).toBeVisible();
  fireEvent.click(screen.getByLabelText("Descending"));
  expect(addresses()).toEqual(["192.0.2.100", "192.0.2.20"]);
  fireEvent.change(screen.getByLabelText("Search leases"), {
    target: { value: "workstation" },
  });
  expect(addresses()).toEqual(["192.0.2.20"]);
});
