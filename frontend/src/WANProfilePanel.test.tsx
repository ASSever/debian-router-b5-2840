import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import WANProfilePanel from "./WANProfilePanel";
import { NetworkTransactionContext } from "./networkTransaction";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each([
  ["static", "waiting", "Static IPv4 · Waiting for WAN settings"],
  ["unknown", "unknown", "External configuration · Unavailable"],
  ["unsupported", "unknown", "Unsupported WAN configuration · Unavailable"],
])(
  "renders the observed %s mode without inferring an active static profile",
  async (protocol, state, message) => {
    const ip = { addresses: [], gateways: [], dns: [], default_route: false };
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          protocol,
          state,
          revision: 0,
          physical_device: "wan0",
          physical_carrier: true,
          ipv4: ip,
          ipv6: ip,
        }),
      ),
    );
    render(<WANProfilePanel />);
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(screen.queryByText("Static IPv4 is active")).not.toBeInTheDocument();
  },
);

it("sends a release only after confirmation for the displayed revision", async () => {
  const ip = { addresses: [], gateways: [], dns: [], default_route: false };
  const fetcher = vi.fn(async (_url: string, init?: RequestInit) =>
    init?.method === "POST"
      ? Response.json({ status: "released" }, { status: 202 })
      : Response.json({
          protocol: "dhcp",
          state: "leased",
          revision: 3,
          physical_device: "wan0",
          physical_carrier: true,
          dhcp_lease: { server: "192.0.2.1", remaining_seconds: 30 },
          ipv4: ip,
          ipv6: ip,
        }),
  );
  vi.stubGlobal("fetch", fetcher);
  render(
    <NetworkTransactionContext.Provider
      value={{ active: false, blocked: false, refresh: vi.fn() }}
    >
      <WANProfilePanel />
    </NetworkTransactionContext.Provider>,
  );
  fireEvent.click(
    await screen.findByRole("button", { name: "Disconnect WAN temporarily" }),
  );
  expect(screen.getByText("192.0.2.1")).toBeInTheDocument();
  expect(fetcher.mock.calls.some(([, init]) => init?.method === "POST")).toBe(
    false,
  );
  fireEvent.click(
    screen.getByRole("button", { name: "Confirm temporary disconnect" }),
  );
  await waitFor(() => {
    expect(fetcher).toHaveBeenCalledWith(
      "/api/network/wan/dhcp/release",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ revision: 3, confirmed: true }),
      }),
    );
  });
});
