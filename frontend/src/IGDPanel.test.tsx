import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router";
import IGDPanel from "./IGDPanel";
import { NetworkTransactionContext } from "./networkTransaction";
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const lease = {
  ID: "A".repeat(26),
  Target: "192.0.2.10",
  Source: "192.0.2.10",
  Owner: "02:00:00:00:00:10",
  Internal: 40001,
  External: 40000,
  Protocol: "TCP",
  Expires: "2026-01-01T04:01:00+03:00",
};
const data = {
  state: "active",
  permissions: { client_a: true, client_b: false },
  revision: "a".repeat(64),
  now: "2026-01-01T01:00:00Z",
  grants: [lease],
};
function mount(blocked = false) {
  render(
    <MemoryRouter>
      <NetworkTransactionContext.Provider
        value={{ active: false, blocked, refresh: vi.fn() }}
      >
        <IGDPanel />
      </NetworkTransactionContext.Provider>
    </MemoryRouter>,
  );
}
const btn = (name: string) => screen.getByRole("button", { name });
it("requires confirmation without assuming that outside access is possible", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(data))
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({ ...data, grants: [] }));
  vi.stubGlobal("fetch", send);
  mount();
  expect(await screen.findByText(/Kernel verified · 60/)).toBeVisible();
  expect(screen.getByText(/upstream NAT/)).toBeVisible();
  fireEvent.click(btn("Revoke lease"));
  expect(btn("Confirm change")).toHaveFocus();
  expect(send).toHaveBeenCalledTimes(1);
  fireEvent.click(btn("Confirm change"));
  await waitFor(() => expect(screen.queryByText(/40000 →/)).toBeNull());
  expect(send.mock.calls.map(([, init]) => init?.method)).toEqual([
    "GET",
    "POST",
    "GET",
  ]);
  expect(JSON.parse(String(send.mock.calls[1][1]?.body))).toEqual({
    action: "revoke",
    confirm: true,
    id: lease.ID,
    revision: data.revision,
  });
});
it("never substitutes a successor when a grant changes", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(data))
    .mockResolvedValueOnce(
      Response.json({ ...data, grants: [{ ...lease, ID: "B".repeat(26) }] }),
    );
  vi.stubGlobal("fetch", send);
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Revoke lease" }));
  fireEvent.click(btn("Refresh UPnP"));
  expect(await screen.findByRole("alert")).toHaveTextContent("record changed");
  expect(btn("Confirm change")).toBeDisabled();
  expect(send).toHaveBeenCalledTimes(2);
});
it("surfaces stale or untrusted data and lets the owner retry", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(new Response("", { status: 503 }))
    .mockResolvedValueOnce(
      Response.json({ ...data, grants: [{ ...lease, External: 22 }] }),
    )
    .mockResolvedValueOnce(Response.json(data));
  vi.stubGlobal("fetch", send);
  mount(true);
  expect(await screen.findByRole("alert")).toHaveTextContent("unknown");
  fireEvent.click(btn("Retry"));
  await waitFor(() => expect(send).toHaveBeenCalledTimes(2));
  expect(screen.queryByText(/WAN 22/)).toBeNull();
  fireEvent.click(btn("Retry"));
  expect(
    await screen.findByRole("button", { name: "Disable UPnP" }),
  ).toBeEnabled();
  expect(btn("Allow requests")).toBeDisabled();
});
