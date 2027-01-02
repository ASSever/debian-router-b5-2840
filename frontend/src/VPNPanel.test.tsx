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
      ...panel(),
      server: {
        ...panel().server,
        revision: "test",
        stale: true,
        peers: [{ name: "trial", zone: "lan", exportable: true }],
      },
      client: panel().client,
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
      revision: "initial",
      preshared_key_set: false,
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
        tunnel6: "",
        allowed_ips: "0.0.0.0/0",
        keepalive: 0,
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
          action: body.action,
          revision: body.revision,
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

it("rejects a late submit even when the browser timer has not run", async () => {
  const fetch = setup();
  fireEvent.click(
    await screen.findByText("Remove block and allow direct traffic"),
  );
  const dialog = within(await screen.findByRole("dialog"));
  fireEvent.click(dialog.getByRole("checkbox"));
  fireEvent.change(dialog.getByLabelText("Confirm administrator password"), {
    target: { value: "fixture" },
  });
  const now = performance.now();
  const clock = vi.spyOn(performance, "now").mockReturnValue(now + 61000);
  try {
    fireEvent.click(dialog.getByText("Confirm action"));
  } finally {
    clock.mockRestore();
  }
  expect(
    await screen.findByText("Confirmation expired. Prepare the action again."),
  ).toBeVisible();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByText("Direct traffic blocked")).toBeVisible();
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    "/api/vpn/status",
    "/api/vpn/prepare",
    "/api/vpn/cancel",
  ]);
});

it.each([
  { action: "client-enable" },
  { revision: "b".repeat(64) },
  { expires_seconds: 61 },
  { expires_seconds: 0 },
])("revokes a mismatched receipt %j", async (invalid) => {
  const fetch = setup();
  const button = await screen.findByText(
    "Remove block and allow direct traffic",
  );
  fetch.mockResolvedValueOnce(
    Response.json({
      ticket: "single",
      action: "client-unprotect",
      revision: panel().revision,
      expires_seconds: 60,
      ...invalid,
    }),
  );
  fireEvent.click(button);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "VPN unavailable.",
  );
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    "/api/vpn/status",
    "/api/vpn/prepare",
    "/api/vpn/cancel",
  ]);
});
it("requires confirmation of a new PSK flag without echoing the submitted key", async () => {
  const fetch = setup();
  const key = await screen.findByLabelText("New pre-shared key");
  const secret = "x".repeat(43) + "=";
  fireEvent.change(key, { target: { value: secret } });
  fireEvent.click(screen.getByText("Set pre-shared key"));
  const dialog = within(await screen.findByRole("dialog"));
  expect(key).toHaveValue("");
  expect(document.body.innerHTML).not.toContain(secret);
  fireEvent.change(dialog.getByLabelText("Confirm administrator password"), {
    target: { value: "fixture" },
  });
  fetch.mockResolvedValueOnce(Response.json(panel()));
  fireEvent.click(dialog.getByText("Confirm action"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "VPN unavailable.",
  );
  expect(screen.queryByText("Direct traffic blocked")).toBeNull();
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    "/api/vpn/status",
    "/api/vpn/prepare",
    "/api/vpn/apply",
  ]);
});
it("does not offer actions when the protection state is missing", async () => {
  const answer = panel();
  vi.stubGlobal("fetch", async () =>
    Response.json({
      ...answer,
      client: { ...answer.client, kill_switch: undefined },
    }),
  );
  render(<VPNPanel />);
  fireEvent.click(screen.getByText("Reload VPN status"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "VPN unavailable.",
  );
  expect(screen.queryByText("Start client")).toBeNull();
});
