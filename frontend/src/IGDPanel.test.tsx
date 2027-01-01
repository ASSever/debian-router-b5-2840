import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router";
import {
  verified,
  applicable,
  secondsLeft,
  reflects,
  type View,
} from "./igdPolicy";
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
  Protocol: "TCP" as const,
  Expires: "2026-01-01T04:01:00+03:00",
};
const data: View = {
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

it("rejects ambiguous leases, incorrect ownership and excess lifetimes", () => {
  const second = { ...lease, ID: "B".repeat(26) };
  expect(verified(data)).toBe(true);
  expect(
    verified({ ...data, grants: [lease, { ...second, Protocol: "UDP" }] }),
  ).toBe(true);
  for (const grants of [
    [lease, second],
    [lease, { ...lease, External: 40009 }],
    [
      lease,
      { ...second, External: 40009 },
      { ...second, ID: "C".repeat(26), External: 40008 },
    ],
    [{ ...lease, Source: "192.0.2.11" }],
    [{ ...lease, Target: "192.0.2.11" }],
    [{ ...lease, Owner: "02:00:00:00:00:11" }],
    [{ ...lease, Expires: "2026-01-01T01:10:01Z" }],
    [{ ...lease, Expires: data.now }],
  ])
    expect(verified({ ...data, grants })).toBe(false);
  for (const state of ["paused", "offline", "off"] as const)
    expect(verified({ ...data, state })).toBe(false);
  expect(verified({ ...data, permissions: null })).toBe(false);
});
it("checks the server deadline even between UI ticks", () => {
  const live = { ...data, received: 15 };
  const change = {
    action: "revoke",
    revision: data.revision,
    id: lease.ID,
    expires: lease.Expires,
  } as const;
  expect(secondsLeft(live, lease, 60014)).toBe(1);
  expect(applicable(live, change, 60014)).toBe(true);
  expect(applicable(live, change, 60015)).toBe(false);
  expect(
    applicable(
      { ...live, grants: [{ ...lease, Expires: "2026-01-01T01:02:00Z" }] },
      change,
      100,
    ),
  ).toBe(false);
  expect(reflects({ ...data, revision: "c".repeat(64) }, change)).toBe(false);
  expect(
    reflects({ ...data, revision: "c".repeat(64), grants: [] }, change),
  ).toBe(true);
});
it("reads back once after a lost response and keeps the outcome uncertain", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(data))
    .mockRejectedValueOnce(new Error())
    .mockResolvedValueOnce(
      Response.json({ ...data, grants: [], revision: "b".repeat(64) }),
    );
  vi.stubGlobal("fetch", send);
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Revoke lease" }));
  fireEvent.click(btn("Confirm change"));
  expect(await screen.findByText(/Change not confirmed/)).toBeVisible();
  await waitFor(() => expect(screen.queryByText(/WAN 40000/)).toBeNull());
  expect(send.mock.calls.map(([, init]) => init?.method)).toEqual([
    "GET",
    "POST",
    "GET",
  ]);
});
it("keeps saved rights separate from access when the segment disappears", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(data))
    .mockResolvedValueOnce(
      Response.json({ ...data, state: "offline", revision: "", grants: null }),
    );
  vi.stubGlobal("fetch", send);
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Revoke lease" }));
  fireEvent.click(btn("Refresh UPnP"));
  await screen.findByText("Permission saved");
  expect(screen.queryByRole("link")).toBeNull();
  expect(btn("Confirm change")).toBeDisabled();
  fireEvent.click(btn("Cancel"));
  expect(
    screen.getByRole("heading", { name: "UPnP port leases" }),
  ).toHaveFocus();
  expect(send).toHaveBeenCalledTimes(2);
});
