import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import PPPoEPanel from "./PPPoEPanel";
import { NetworkTransactionContext } from "./networkTransaction";

const { api } = vi.hoisted(() => ({ api: vi.fn() }));
vi.mock("./auth", () => ({ useApi: () => api }));

afterEach(cleanup);

it.each(["connected", "disconnected"])(
  "keeps the saved password only when explicitly selected (%s)",
  async (state) => {
    api.mockClear();
    api.mockImplementation(async (path: string) => {
      if (path === "/api/network/wan/pppoe") {
        return Response.json({
          configured: true,
          state,
          interface: "ppp0",
          address: state === "connected" ? "192.0.2.3" : undefined,
        });
      }
      return Response.json({});
    });
    render(
      <NetworkTransactionContext.Provider
        value={{ active: false, blocked: false, refresh: vi.fn() }}
      >
        <PPPoEPanel
          refreshProfile={vi.fn()}
          line={{
            protocol: "pppoe",
            can_apply: true,
            revision: 3,
            interface: "enp1s0",
            config: { vlan_id: 0, priority: 0, mac: "", mtu: 0 },
          }}
          profile={{
            protocol: "pppoe",
            state: "connected",
            can_switch_ipv4: true,
            revision: 3,
            physical_device: "enp1s0",
            physical_carrier: true,
            ipv4: { addresses: [], gateways: [], dns: [], default_route: true },
            ipv6: {
              addresses: [],
              gateways: [],
              dns: [],
              default_route: false,
            },
          }}
        />
      </NetworkTransactionContext.Provider>,
    );
    const keep = await screen.findByLabelText("Keep the saved PPPoE password");
    const password = screen.getByLabelText("PPPoE password");
    expect(password).toBeRequired();
    expect(
      screen.getByRole("button", { name: "Reconnect PPPoE" }),
    ).toBeEnabled();
    fireEvent.change(password, { target: { value: "local-draft" } });
    fireEvent.change(screen.getByLabelText("PPPoE login"), {
      target: { value: "fixture-user" },
    });
    fireEvent.click(keep);
    expect(password).toBeDisabled();
    expect(password).toHaveValue("");
    fireEvent.click(
      screen.getByRole("button", { name: "Update PPPoE account temporarily" }),
    );
    await waitFor(() => {
      const request = api.mock.calls.find(
        ([, options]) => options?.method === "POST",
      );
      expect(JSON.parse(request?.[1].body as string)).toEqual({
        username: "fixture-user",
        keep_password: true,
        revision: 3,
      });
    });
  },
);
