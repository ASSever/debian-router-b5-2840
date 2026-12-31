import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, it, expect, vi } from "vitest";
import VPNPanel from "./VPNPanel";
const { showModal, close } = HTMLDialogElement.prototype;
afterEach(() => {
  cleanup();
  Object.assign(HTMLDialogElement.prototype, { showModal, close });
  vi.unstubAllGlobals();
});
it("renders stale status without offering a secret or a change", async () => {
  const fetch = vi.fn(async () =>
    Response.json({
      server: {
        revision: "test",
        stale: true,
        peers: [{ name: "trial", zone: "lan", exportable: true }],
      },
      client: {},
    }),
  );
  vi.stubGlobal("fetch", fetch);
  render(<VPNPanel />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Reload VPN status"));
  expect(await screen.findByText("Export peer")).toBeDisabled();
  expect(screen.getByText("Revoke peer")).toBeDisabled();
  expect(screen.getByRole("alert")).toBeVisible();
  expect(screen.queryByLabelText("Confirm administrator password")).toBeNull();
});

function panel(active = false) {
  return {
    revision: "a".repeat(64),
    observed_at: "2026-01-01T10:00:00Z",
    restricted: false,
    startup: { mode: active ? "once" : "off", role: active ? "client" : "" },
    server: { revision: "initial", active: false, stale: false, peers: [] },
    client: {
      active,
      stale: false,
      kill_switch: active ? "tunnel_only" : "blocked",
      probe: "not_run",
      profile: {
        selected: {
          ipv4: "192.0.2.100",
          ipv6: "",
          mac: "02:00:00:00:01:02",
          mode: "kill",
        },
        tunnel4: "10.77.0.2",
        endpoint: "198.51.100.1:51828",
        dns: "10.77.0.1",
      },
    },
  };
}
function setup(active = false) {
  // jsdom does not implement modal dialogs. Exercise native focus in Chromium.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
  const fetch = vi.fn(async (path: string, init: RequestInit) => {
    const op = path.split("/").pop();
    const body = JSON.parse(String(init.body || "{}"));
    switch (op) {
      case "prepare":
        return Response.json({
          ...body,
          ticket: "single",
          expires_seconds: 60,
        });
      case "cancel":
        return new Response(null, { status: 204 });
      case "probe":
        return Response.json({
          ...panel(true),
          client: { ...panel(true).client, probe: "failed" },
        });
      case "status":
        return Response.json(panel(active));
      default:
        return Response.json({ error: "vpn_changed" }, { status: 409 });
    }
  });
  vi.stubGlobal("fetch", fetch);
  render(<VPNPanel />);
  fireEvent.click(screen.getByText("Reload VPN status"));
  return fetch;
}
it("keeps the stopped client blocked until a separate decision and revokes an abandoned action", async () => {
  const fetch = setup();
  const button = await screen.findByText(
    "Remove block and allow direct traffic",
  );
  expect(screen.getByText("Direct traffic blocked")).toBeVisible();
  fireEvent.click(button);
  const dialog = within(await screen.findByRole("dialog"));
  const password = dialog.getByLabelText("Confirm administrator password");
  expect(dialog.getByRole("checkbox")).toBeRequired();
  fireEvent.change(password, { target: { value: "fixture" } });
  fireEvent(window, new Event("pagehide"));
  expect(screen.queryByLabelText("Confirm administrator password")).toBeNull();
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    "/api/vpn/status",
    "/api/vpn/prepare",
    "/api/vpn/cancel",
  ]);
});
it("never substitutes a running interface for a successful DNS probe", async () => {
  const fetch = setup(true);
  fireEvent.click(await screen.findByText("Probe tunnel DNS"));
  const result = await screen.findByText(
    "DNS failed. Check the peer and resolver.",
  );
  await waitFor(() => expect(result).toHaveFocus());
  expect(screen.getByText("Stop client")).toBeEnabled();
  expect(
    screen.queryByText("Remove block and allow direct traffic"),
  ).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
});
it("reports a conflicting apply once and requires fresh state", async () => {
  const fetch = setup(true);
  fireEvent.click(await screen.findByText("Stop client"));
  const dialog = within(await screen.findByRole("dialog"));
  fireEvent.change(dialog.getByLabelText("Confirm administrator password"), {
    target: { value: "fixture" },
  });
  fireEvent.click(dialog.getByText("Confirm action"));
  const conflict = await screen.findByRole("alert");
  expect(conflict).toHaveTextContent("Reload VPN status.");
  await waitFor(() => expect(conflict).toHaveFocus());
  expect(screen.queryByText("Stop client")).toBeNull();
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    "/api/vpn/status",
    "/api/vpn/prepare",
    "/api/vpn/apply",
  ]);
});
