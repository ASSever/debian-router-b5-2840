import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import LANPanel from "./LANPanel";
import NetworkTransactionProvider from "./NetworkTransactionProvider";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("blocks incompatible dependencies and applies a clean preview with its revision", async () => {
  const config = {
    address: "192.0.2.1/24",
    pool_start: "192.0.2.100",
    pool_end: "192.0.2.200",
  };
  const revision = "a".repeat(64);
  let blocked = true;
  const pending = {
    transaction_id: "a".repeat(32),
    expires_at: new Date(Date.now() + 300_000).toISOString(),
  };
  let applied = false;
  const fetch = vi
    .fn<typeof globalThis.fetch>()
    .mockImplementation((url, init) => {
      if (url === "/api/network/transaction") {
        return response(200, {
          server_time: new Date().toISOString(),
          transaction: applied
            ? {
                id: pending.transaction_id,
                deadline: pending.expires_at,
                kind: "lan",
                stage: "pending",
              }
            : null,
          can_confirm: false,
        });
      }
      if (url === "/api/network/lan/preview") {
        return response(200, {
          candidate: config,
          current: config,
          revision,
          endpoint: {
            gateway: "192.0.2.1",
            subnet: "192.0.2.0/24",
            prefix: 24,
            url: "https://router.home.arpa:8443/lan",
          },
          reservations: 1,
          port_forwards: 0,
          blocked_count: blocked ? 1 : 0,
          blocked: blocked
            ? [{ code: "lan_reservation_conflict", address: "198.51.100.8" }]
            : [],
        });
      }
      if (init?.method === "POST") {
        applied = true;
        return response(202, pending);
      }
      return response(200, {
        config,
        pending: applied ? pending : undefined,
        addresses: [],
        managed: true,
        ready: true,
        wan_online: true,
      });
    });
  vi.stubGlobal("fetch", fetch);
  render(
    <NetworkTransactionProvider authorized>
      <LANPanel />
    </NetworkTransactionProvider>,
  );
  await screen.findByText(/Active addresses/);
  const previewButton = screen.getByRole("button", {
    name: "Preview LAN change",
  });
  fireEvent.click(previewButton);
  expect(await screen.findByText(/198.51.100.8/)).toBeVisible();
  expect(
    screen.getByRole("button", { name: "Apply LAN temporarily" }),
  ).toBeDisabled();
  blocked = false;
  fireEvent.click(previewButton);
  expect(
    await screen.findByText(
      "Existing reservations and port forwards remain valid.",
    ),
  ).toBeVisible();
  fireEvent.click(
    screen.getByRole("button", { name: "Apply LAN temporarily" }),
  );
  expect(await screen.findByText(/Automatic rollback in \d+ s/)).toBeVisible();
  const apply = fetch.mock.calls.find(
    ([path, init]) => path === "/api/network/lan" && init?.method === "POST",
  );
  expect(JSON.parse(String(apply?.[1]?.body))).toEqual({
    ...config,
    revision,
  });
});

function response(status: number, body: unknown) {
  return Promise.resolve({
    ok: status < 400,
    json: async () => body,
  } as Response);
}

it("shows the overlapping interfaces and fills the suggested subnet and pool", async () => {
  const config = {
    address: "192.168.1.1/24",
    pool_start: "192.168.1.100",
    pool_end: "192.168.1.200",
  };
  const suggested = {
    address: "192.168.10.1/24",
    pool_start: "192.168.10.100",
    pool_end: "192.168.10.200",
  };
  const fetch = vi
    .fn<typeof globalThis.fetch>()
    .mockImplementation((_url, init) =>
      init?.method === "POST"
        ? response(409, {
            error: "lan_overlap",
            interfaces: ["enp1s0", "wlp3s0"],
            prefix: "192.168.1.0/24",
            suggestion: suggested,
          })
        : response(200, {
            config,
            addresses: [],
            managed: false,
            wan_online: true,
          }),
    );
  vi.stubGlobal("fetch", fetch);
  render(<LANPanel />);
  expect(await screen.findByText(/Active addresses/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Preview LAN change" }));
  expect(await screen.findByText(/enp1s0, wlp3s0/)).toBeInTheDocument();
  expect(fetch.mock.calls[1][1]?.body).toBe(JSON.stringify(config));
  fireEvent.click(screen.getByRole("button", { name: "Use 192.168.10.1/24" }));
  expect(screen.getByLabelText("LAN IPv4 gateway")).toHaveValue("192.168.10.1");
  expect(screen.getByLabelText("LAN prefix or subnet mask")).toHaveValue("24");
  expect(screen.getByLabelText("DHCP pool start")).toHaveValue(
    suggested.pool_start,
  );
  expect(screen.getByLabelText("DHCP pool end")).toHaveValue(
    suggested.pool_end,
  );
});
