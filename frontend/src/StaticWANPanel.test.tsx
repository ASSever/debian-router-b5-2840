import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import StaticWANPanel from "./StaticWANPanel";
import AdministratorSession from "./AdministratorSession";
import AuthProvider from "./AuthProvider";
import NetworkTransactionProvider from "./NetworkTransactionProvider";
import { useAuth } from "./auth";

function TestPage() {
  return (
    <AuthProvider>
      <AdministratorSession />
      <ProtectedWAN />
    </AuthProvider>
  );
}

function ProtectedWAN() {
  const { access } = useAuth();
  return access === "signed-in" ? (
    <NetworkTransactionProvider authorized>
      <StaticWANPanel
        profile={{
          protocol: "dhcp",
          state: "leased",
          can_switch_ipv4: true,
          revision: 3,
          physical_device: "enp1s0",
          physical_carrier: true,
          ipv4: {
            addresses: ["198.51.100.104/24"],
            gateways: ["198.51.100.1"],
            dns: ["198.51.100.1", "1.1.1.1"],
            default_route: true,
          },
          ipv6: { addresses: [], gateways: [], dns: [], default_route: false },
        }}
      />
    </NetworkTransactionProvider>
  ) : null;
}

function response(status: number, value?: unknown): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => value,
  } as Response;
}

describe("Static WAN controls", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    fetchMock.mockReset();
  });

  it("signs in, pre-fills the current WAN lease, applies settings, and restores them", async () => {
    const expiry = new Date(Date.now() + 120_000).toISOString();
    const id = "0123456789abcdef0123456789abcdef";
    let stage: "pending" | "rolled-back" | null = null;
    fetchMock.mockImplementation((input, init) => {
      if (input === "/api/auth/session" && init?.method === "GET") {
        return Promise.resolve(response(401, { error: "unauthorized" }));
      }
      if (input === "/api/proxy/subscription") {
        return Promise.resolve(
          response(200, { imported: 0, rejected: 0, rows: [] }),
        );
      }
      if (input === "/api/auth/login") {
        return Promise.resolve(response(200, { must_change_password: false }));
      }
      if (input === "/api/network/transaction") {
        return Promise.resolve(
          response(200, {
            server_time: new Date().toISOString(),
            can_confirm: stage === "pending",
            transaction: stage
              ? { id, kind: "static-wan", stage, deadline: expiry }
              : null,
          }),
        );
      }
      if (input === "/api/network/wan/static") {
        stage = "pending";
        return Promise.resolve(
          response(202, {
            transaction_id: id,
            expires_at: expiry,
          }),
        );
      }
      if (input === "/api/network/wan/static/rollback") {
        stage = "rolled-back";
        return Promise.resolve(response(200, { status: "rolled_back" }));
      }
      return Promise.resolve(response(404, { error: "not_found" }));
    });

    render(<TestPage />);
    fireEvent.change(await screen.findByLabelText("Administrator password"), {
      target: { value: "test-admin-password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    const address = await screen.findByLabelText("IPv4 address / prefix");
    await waitFor(() => {
      expect(address).toHaveValue("198.51.100.104/24");
      expect(screen.getByLabelText("Gateway")).toHaveValue("198.51.100.1");
      expect(
        screen.getByLabelText("DNS servers, separated by commas"),
      ).toHaveValue("198.51.100.1, 1.1.1.1");
    });

    const apply = screen.getByRole("button", { name: "Apply temporarily" });
    await waitFor(() => expect(apply).toBeEnabled());
    fireEvent.click(apply);
    expect(
      await screen.findByText(/Automatic rollback in/),
    ).toBeInTheDocument();
    const applyCall = fetchMock.mock.calls.find(
      ([input]) => input === "/api/network/wan/static",
    );
    expect(applyCall?.[1]?.body).toBe(
      JSON.stringify({
        address: "198.51.100.104/24",
        gateway: "198.51.100.1",
        dns: ["198.51.100.1", "1.1.1.1"],
        revision: 3,
      }),
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Restore previous settings" }),
    );
    expect(
      await screen.findByText(
        "The router restored the previous network settings.",
      ),
    ).toBeInTheDocument();
  });

  it("explains an invalid gateway and does not start a rollback transaction", async () => {
    fetchMock.mockImplementation((input, init) => {
      if (input === "/api/auth/session" && init?.method === "GET") {
        return Promise.resolve(
          response(200, { authenticated: true, must_change_password: false }),
        );
      }
      if (input === "/api/network/transaction") {
        return Promise.resolve(
          response(200, {
            server_time: new Date().toISOString(),
            can_confirm: false,
            transaction: null,
          }),
        );
      }
      if (input === "/api/proxy/subscription") {
        return Promise.resolve(
          response(200, { imported: 0, rejected: 0, rows: [] }),
        );
      }
      if (input === "/api/network/wan/static") {
        return Promise.resolve(
          response(400, { error: "invalid_static_gateway" }),
        );
      }
      return Promise.resolve(response(404, { error: "not_found" }));
    });

    render(<TestPage />);
    const gateway = await screen.findByLabelText("Gateway");
    await waitFor(() => {
      expect(screen.getByLabelText("IPv4 address / prefix")).toHaveValue(
        "198.51.100.104/24",
      );
      expect(
        screen.getByLabelText("DNS servers, separated by commas"),
      ).toHaveValue("198.51.100.1, 1.1.1.1");
    });
    fireEvent.change(gateway, {
      target: { value: "203.0.113.1" },
    });
    const apply = screen.getByRole("button", { name: "Apply temporarily" });
    await waitFor(() => expect(apply).toBeEnabled());
    fireEvent.click(apply);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The gateway must be a usable address in the WAN subnet.",
    );
    expect(
      screen.queryByRole("button", { name: "Confirm settings" }),
    ).not.toBeInTheDocument();
  });

  it("saves a normalized Static IPv4 draft without an active WAN mutation", async () => {
    const snapshot = {
      revision: 4,
      version: 1,
      wan: { mode: "dhcp" },
      proxy_subscription_ref: "proxy-subscription",
    };
    fetchMock.mockImplementation(async (input, init) => {
      if (input === "/api/auth/session") {
        return response(200, {
          authenticated: true,
          must_change_password: false,
        });
      }
      if (input === "/api/config/desired") {
        return new Response(JSON.stringify(snapshot), {
          headers: { ETag: init?.method === "PUT" ? '"5"' : '"4"' },
        });
      }
      return response(404);
    });

    render(<TestPage />);
    fireEvent.change(await screen.findByLabelText("IPv4 address / prefix"), {
      target: { value: "198.51.100.110" },
    });
    fireEvent.change(screen.getByLabelText(/Netmask/), {
      target: { value: "255.255.255.0" },
    });
    const save = screen.getByRole("button", { name: "Save Static IPv4 draft" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByText("Static IPv4 draft saved.")).toBeVisible();
    const change = fetchMock.mock.calls.filter(
      ([, init]) => init?.method === "PUT",
    );
    expect(change).toHaveLength(1);
    const [path, init] = change[0];
    expect(path).toBe("/api/config/desired");
    expect(new Headers(init?.headers).get("If-Match")).toBe('"4"');
    expect(JSON.parse(String(init?.body))).toEqual({
      version: 1,
      proxy_subscription_ref: "proxy-subscription",
      wan: {
        mode: "static",
        static: {
          address: "198.51.100.110/24",
          gateway: "198.51.100.1",
          dns: ["198.51.100.1", "1.1.1.1"],
        },
      },
    });
    expect(
      fetchMock.mock.calls.some(([, init]) => init?.method === "POST"),
    ).toBe(false);
  });

  it("requires a new password after first login", async () => {
    fetchMock.mockImplementation((input, init) => {
      if (input === "/api/auth/session" && init?.method === "GET") {
        return Promise.resolve(response(401, { error: "unauthorized" }));
      }
      if (input === "/api/auth/login") {
        return Promise.resolve(response(200, { must_change_password: true }));
      }
      if (input === "/api/auth/password") {
        return Promise.resolve(response(204));
      }
      return Promise.resolve(response(404, { error: "not_found" }));
    });

    render(<TestPage />);
    fireEvent.change(await screen.findByLabelText("Administrator password"), {
      target: { value: "initial-admin-password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    fireEvent.change(
      await screen.findByLabelText("Current administrator password"),
      { target: { value: "initial-admin-password" } },
    );
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "replacement-password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect(
      await screen.findByText(
        "Password updated. Sign in again with the new password.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeInTheDocument();
  });
});
