import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import App from "./App";

function healthResponse(healthy: boolean): Response {
  return {
    ok: healthy,
    status: healthy ? 200 : 503,
    json: async () => ({ status: healthy ? "ok" : "unavailable" }),
  } as Response;
}

function anonymousSessionResponse(): Response {
  return {
    ok: false,
    status: 401,
    json: async () => ({ error: "unauthorized" }),
  } as Response;
}

function signedInSessionResponse(): Response {
  return {
    ok: true,
    status: 200,
    json: async () => ({ authenticated: true, must_change_password: false }),
  } as Response;
}

function interfaceResponse(): Response {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      interfaces: [
        {
          name: "enp1s0",
          operational_state: "up",
          carrier: true,
          speed_mbps: 1000,
          hardware: {
            kind: "ethernet",
            presence: "present",
            physical_wan_eligible: true,
            device_id: "port-a",
          },
        },
        {
          name: "enp2s0",
          operational_state: "down",
          carrier: false,
          speed_mbps: null,
          hardware: {
            kind: "ethernet",
            presence: "present",
            physical_wan_eligible: true,
            device_id: "port-b",
          },
        },
        {
          name: "wlp3s0",
          operational_state: "up",
          carrier: true,
          speed_mbps: null,
          hardware: {
            kind: "wifi",
            presence: "present",
            physical_wan_eligible: false,
          },
        },
      ],
    }),
  } as Response;
}

function dhcpResponse(leaseState: "leased" | "link_down"): Response {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      interface: "enp1s0",
      link_state: leaseState === "leased" ? "carrier" : "no-carrier",
      lease_state: leaseState,
      addresses: leaseState === "leased" ? ["192.0.2.10/24"] : [],
      gateway: leaseState === "leased" ? "192.0.2.1" : "",
      dns: leaseState === "leased" ? ["192.0.2.53"] : [],
    }),
  } as Response;
}

describe("router API health indicator", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    window.localStorage.clear();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    fetchMock.mockReset();
  });

  it("updates from reachable to unreachable and back", async () => {
    const healthResults = [true, false, true];
    fetchMock.mockImplementation((input) => {
      if (input === "/api/auth/session") {
        return Promise.resolve(anonymousSessionResponse());
      }
      if (input === "/api/network/interfaces") {
        return Promise.resolve(interfaceResponse());
      }
      return Promise.resolve(healthResponse(healthResults.shift() ?? true));
    });

    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("API online"),
    );
    expect(screen.getByRole("button", { name: "Check now" })).toBeEnabled();
    expect(fetchMock).toHaveBeenCalledWith(
      "/healthz",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("Connection lost"),
    );
    expect(screen.getByText(/not responding/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("API online"),
    );
    fireEvent.click(screen.getByRole("link", { name: "Internet" }));
    expect(
      screen.getByText("Sign in to view network interfaces and DHCP status."),
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith(
      "/api/network/interfaces",
      expect.anything(),
    );
  });

  it("shows live port details and accepts only distinct WAN and LAN interfaces", async () => {
    fetchMock.mockImplementation((input) =>
      Promise.resolve(
        input === "/api/auth/session"
          ? signedInSessionResponse()
          : input === "/api/network/interfaces"
            ? interfaceResponse()
            : healthResponse(input === "/healthz"),
      ),
    );

    render(<App />);

    fireEvent.click(screen.getByRole("link", { name: "Internet" }));
    expect(await screen.findByText("1,000 Mbps")).toBeInTheDocument();
    expect(screen.getByText("No link")).toBeInTheDocument();
    expect(screen.getByText("No negotiated speed")).toBeInTheDocument();
    expect(screen.getByText("Speed unknown")).toBeInTheDocument();

    const wan = screen.getByLabelText("WAN interface");
    const lan = screen.getByLabelText("LAN interface");
    const confirm = screen.getByRole("button", { name: "Confirm selection" });
    fireEvent.change(wan, { target: { value: "enp1s0" } });
    fireEvent.change(lan, { target: { value: "enp1s0" } });
    const wizard = within(
      screen.getByRole("region", { name: "Choose WAN and LAN ports" }),
    );
    expect(wizard.getByRole("alert")).toHaveTextContent(
      "WAN and LAN must use different interfaces.",
    );
    expect(confirm).toBeDisabled();

    fireEvent.change(lan, { target: { value: "enp2s0" } });
    expect(wizard.queryByRole("alert")).not.toBeInTheDocument();
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    expect(
      screen.getByText(
        "Port selection accepted. Network settings have not been applied.",
      ),
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/network/interfaces",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    );
  });

  it("shows a WAN DHCP lease and refreshes after link recovery", async () => {
    let leaseState: "leased" | "link_down" = "link_down";
    fetchMock.mockImplementation((input) => {
      if (input === "/api/auth/session") {
        return Promise.resolve(signedInSessionResponse());
      }
      if (input === "/api/network/interfaces") {
        return Promise.resolve(interfaceResponse());
      }
      if (
        typeof input === "string" &&
        input.startsWith("/api/network/dhcp?interface=")
      ) {
        return Promise.resolve(dhcpResponse(leaseState));
      }
      return Promise.resolve(healthResponse(input === "/healthz"));
    });

    render(<App />);
    fireEvent.click(screen.getByRole("link", { name: "Internet" }));
    expect(await screen.findByText("1,000 Mbps")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("WAN interface"), {
      target: { value: "enp1s0" },
    });
    fireEvent.change(screen.getByLabelText("LAN interface"), {
      target: { value: "enp2s0" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm selection" }));

    expect(await screen.findByText("WAN link is down")).toBeInTheDocument();
    leaseState = "leased";
    fireEvent.click(
      screen.getByRole("button", { name: "Refresh DHCP status" }),
    );
    expect(await screen.findByText("DHCP lease acquired")).toBeInTheDocument();
    expect(screen.getByText("Address: 192.0.2.10/24")).toBeInTheDocument();
    expect(screen.getByText("Gateway: 192.0.2.1")).toBeInTheDocument();
    expect(screen.getByText("DNS: 192.0.2.53")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/network/dhcp?interface=enp1s0",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    );
  });
});
