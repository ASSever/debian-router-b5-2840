import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import WANProfilePanel from "./WANProfilePanel";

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
