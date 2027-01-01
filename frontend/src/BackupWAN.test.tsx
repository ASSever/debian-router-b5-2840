import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import RoutingPanel from "./RoutingPanel";
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const port = { device: "enp9s0", device_id: "port-" + "b".repeat(32) };
const snapshot = {
  revision: "c".repeat(64),
  config: { routes: [], ipv6: null },
};
it("leaves failover off until a discovered port is explicitly selected", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ ...snapshot, backup_ports: [port] }))
    .mockResolvedValueOnce(
      Response.json(
        {
          transaction_id: "e".repeat(32),
          expires_at: new Date(Date.now() + 120000).toISOString(),
        },
        { status: 202 },
      ),
    );
  vi.stubGlobal("fetch", fetch);
  const pending = vi.fn();
  render(<RoutingPanel readOnly={false} onPending={pending} />);
  const pick = await screen.findByLabelText("Spare Ethernet port");
  expect(pick).toHaveValue("");
  fireEvent.change(pick, { target: { value: port.device } });
  fireEvent.change(screen.getByLabelText("Backup IPv4 address / prefix"), {
    target: { value: "192.0.2.2/24" },
  });
  fireEvent.change(screen.getByLabelText("Backup gateway and DNS server"), {
    target: { value: "192.0.2.1" },
  });
  expect(fetch).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText("Apply routing temporarily"));
  await waitFor(() => expect(pending).toHaveBeenCalled());
  expect(JSON.parse(fetch.mock.calls[1][1].body)).toMatchObject({
    revision: snapshot.revision,
    backup_wan: { ...port, address: "192.0.2.2/24", gateway: "192.0.2.1" },
  });
});
it("reports missing hardware and unsupported modems even with firewall off", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValueOnce(Response.json(snapshot)),
  );
  render(<RoutingPanel diagnosticsOnly readOnly onPending={vi.fn()} />);
  expect(await screen.findByText(/No spare Ethernet/)).toBeVisible();
  expect(screen.getByText(/Modems are not supported/)).toBeVisible();
  expect(screen.queryByLabelText("Spare Ethernet port")).toBeNull();
});

it("keeps the active profile intact until failover has been disabled and confirmed", async () => {
  const backup_wan = {
    ...port,
    address: "198.51.100.2/24",
    gateway: "198.51.100.1",
  };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValueOnce(
      Response.json({
        ...snapshot,
        config: { ...snapshot.config, backup_wan },
        backup_ports: [
          { device: "enp9s1", device_id: "port-" + "a".repeat(32) },
        ],
      }),
    ),
  );
  render(<RoutingPanel readOnly={false} onPending={vi.fn()} />);
  const pick = await screen.findByLabelText("Spare Ethernet port");
  expect(screen.getByText(/To change the port/)).toBeVisible();
  expect(screen.queryByRole("option", { name: "enp9s1" })).toBeNull();
  const address = () => screen.getByLabelText("Backup IPv4 address / prefix");
  expect(address()).toHaveAttribute("readonly");
  fireEvent.change(pick, { target: { value: "" } });
  fireEvent.change(pick, { target: { value: port.device } });
  expect(address()).toHaveValue(backup_wan.address);
});
