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
it("sends a versioned gateway choice and never submits a disabled selector", async () => {
  const revision = "b".repeat(64);
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({
        revision,
        path_segments: ["lan", "vlan-10"],
        config: { ipv6: null, routes: [] },
      }),
    )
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
  fireEvent.click(await screen.findByText("Add path rule"));
  const set = (name: string, value: string) =>
    fireEvent.change(screen.getByLabelText(name), { target: { value } });
  set("Source segment", "vlan-10");
  set("Source IP (optional)", "192.0.2.9");
  expect(screen.getByLabelText("Device MAC (optional)")).toBeDisabled();
  set("Destination CIDR", "203.0.113.0/24");
  set("Outbound path", "alternate");
  set("Alternate next hop", "198.51.100.1");
  expect(fetch).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText("Apply routing temporarily"));
  await waitFor(() => expect(pending).toHaveBeenCalled());
  expect(JSON.parse(fetch.mock.calls[1][1].body)).toMatchObject({
    revision,
    paths: [
      {
        priority: 10,
        segment: "vlan-10",
        ip: "192.0.2.9",
        destination: "203.0.113.0/24",
        protocol: "any",
        path: "alternate",
        gateway: "198.51.100.1",
        fallback: "block",
      },
    ],
  });
  set("Outbound path", "direct");
  expect(screen.queryByLabelText("Alternate next hop")).toBeNull();
  fireEvent.click(screen.getByText("Remove path rule"));
  expect(screen.getByText("No routing policies configured.")).toBeVisible();
});
