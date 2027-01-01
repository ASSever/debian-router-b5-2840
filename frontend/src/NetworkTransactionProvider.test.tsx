import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import FirewallPanel from "./FirewallPanel";
import LANPanel from "./LANPanel";
import NetworkTransactionProvider from "./NetworkTransactionProvider";
import { transactionPath, type Transaction } from "./networkTransaction";

const start = Date.UTC(2026, 0, 1);
const id = "a".repeat(32);
const other = "b".repeat(32);

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function fixture(kind: Transaction["kind"], offset = 0) {
  vi.useFakeTimers({ now: start + offset * 1000 });
  const state = {
    id,
    stage: "pending" as Transaction["stage"],
    time: start,
    deadline: start + 120_000,
    formID: id,
  };
  function snapshot() {
    return Response.json({
      server_time: new Date(state.time).toISOString(),
      can_confirm: kind === "static-wan",
      transaction: {
        id: state.id,
        kind,
        deadline: new Date(state.deadline).toISOString(),
        stage: state.stage,
      },
    });
  }
  const journal = vi.fn(async () => snapshot());
  const request = vi.fn<typeof fetch>(async (url) => {
    if (url === transactionPath) return journal();
    const pending =
      state.stage === "pending"
        ? {
            transaction_id: state.formID,
            expires_at: new Date(state.deadline).toISOString(),
          }
        : undefined;
    if (url === "/api/network/lan")
      return Response.json({
        config: {
          address: "192.0.2.1/24",
          pool_start: "192.0.2.2",
          pool_end: "192.0.2.9",
        },
        managed: true,
        addresses: [],
        pending,
        transition: { id: state.formID, stage: state.stage },
      });
    if (url === "/api/network/firewall")
      return Response.json({ enabled: false, pending });
    throw new Error("Unexpected request");
  });
  vi.stubGlobal("fetch", request);
  const mount = () =>
    render(
      <NetworkTransactionProvider authorized>
        {kind === "lan" ? (
          <LANPanel />
        ) : kind === "firewall" ? (
          <FirewallPanel />
        ) : null}
      </NetworkTransactionProvider>,
    );
  return { state, request, journal, snapshot, mount };
}

async function advance(ms = 0) {
  await act(() => vi.advanceTimersByTimeAsync(ms));
}

for (const kind of ["lan", "firewall"] as const) {
  it.each([-300, 0, 300])(
    `synchronizes ${kind} at browser offset %i seconds`,
    async (offset) => {
      const { mount } = fixture(kind, offset);
      await advance(600_000);
      vi.setSystemTime(start + offset * 1000);
      mount();
      await advance();
      await advance(1000);
      expect(screen.getAllByRole("timer").map((t) => t.textContent)).toEqual([
        "1:59",
        expect.stringContaining("119 s"),
      ]);
    },
  );
}

const confirm = () => screen.getByRole("button", { name: "Confirm firewall" });
const restore = () =>
  screen.getByRole("button", { name: "Restore previous firewall" });

it("closes both actions at the exact deadline and waits for the server decision", async () => {
  const { state, mount, request } = fixture("firewall", -300);
  state.deadline = start + 1000;
  mount();
  await advance();
  expect(confirm()).toBeEnabled();
  expect(restore()).toBeEnabled();
  await advance(999);
  expect(screen.getAllByRole("timer").map((t) => t.textContent)).toEqual([
    "0:01",
    expect.stringContaining("1 s"),
  ]);
  state.time = state.deadline;
  await advance(1);
  expect(screen.queryAllByRole("timer")).toHaveLength(0);
  expect(confirm()).toBeDisabled();
  expect(restore()).toBeDisabled();
  expect(screen.queryByText(/router restored/)).toBeNull();
  fireEvent.click(confirm());
  fireEvent.click(restore());
  expect(request.mock.calls.some(([, init]) => init?.method === "POST")).toBe(
    false,
  );
  state.stage = "rolled-back";
  await advance(2000);
  expect(
    screen.getByText(/router restored the previous network/),
  ).toBeVisible();
  expect(screen.queryByRole("button", { name: "Confirm firewall" })).toBeNull();
});

it("ignores an old ID returned after the tab slept and a new transaction ended", async () => {
  const { state, mount, journal, snapshot } = fixture("firewall");
  mount();
  await advance();
  const old = snapshot();
  let release!: (response: Response) => void;
  journal.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        release = resolve;
      }),
  );
  fireEvent.focus(window);
  expect(confirm()).toBeDisabled();
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  fireEvent(document, new Event("visibilitychange"));
  const calls = journal.mock.calls.length;
  await advance(121_000);
  expect(journal).toHaveBeenCalledTimes(calls);
  state.time = start + 121_000;
  state.id = other;
  state.stage = "rolled-back";
  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  await advance();
  release(old);
  await advance();
  expect(
    screen.getByText(/router restored the previous network/),
  ).toBeVisible();
  expect(screen.queryByText(/router confirmed/)).toBeNull();
  expect(screen.queryByRole("timer")).toBeNull();
  expect(screen.queryByRole("button", { name: "Confirm firewall" })).toBeNull();
});

it("blocks a mismatched form, allows manual retry and follows another tab", async () => {
  const { state, mount } = fixture("firewall");
  state.formID = other;
  mount();
  await advance();
  expect(confirm()).toBeDisabled();
  expect(restore()).toBeDisabled();
  expect(screen.getAllByRole("timer")).toHaveLength(1);
  state.formID = id;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await advance();
  expect(confirm()).toBeEnabled();
  state.stage = "confirmed";
  fireEvent(window, new Event("online"));
  expect(confirm()).toBeDisabled();
  await advance();
  expect(screen.getByText(/router confirmed the network/)).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Restore previous firewall" }),
  ).toBeNull();
});

it("retries a transient read failure without replaying a write", async () => {
  const { state, mount, request } = fixture("lan");
  state.stage = "rolling-back";
  mount();
  await advance();
  const normal = request.getMockImplementation()!;
  let attempts = 0;
  request.mockImplementation((path, options) => {
    if (path === "/api/network/lan" && attempts++ === 0)
      return Promise.resolve(Response.json({}, { status: 503 }));
    return normal(path, options);
  });
  state.stage = "rolled-back";
  fireEvent.focus(window);
  await advance();
  await advance(260);
  expect(attempts).toBe(2);
  expect(
    screen.getByText("The router restored the previous LAN settings."),
  ).toBeVisible();
  expect(request.mock.calls.some(([, init]) => init?.method === "POST")).toBe(
    false,
  );
});

it("waits for the rollback lock before reloading the LAN profile", async () => {
  const { state, mount, request } = fixture("lan");
  mount();
  await advance();
  await advance(1);
  const reads = () =>
    request.mock.calls.filter(([url]) => url === "/api/network/lan").length;
  const before = reads();
  state.stage = "rolling-back";
  await advance(3000);
  await advance(1);
  expect(reads()).toBe(before);
  expect(
    screen.getByRole("button", { name: "Restore previous LAN" }),
  ).toBeDisabled();
  state.stage = "rolled-back";
  await advance(3000);
  await advance(1);
  expect(reads()).toBe(before + 1);
  expect(
    screen.getByText("The router restored the previous LAN settings."),
  ).toBeVisible();
});

it("checks again on activation if the clock paused between ticks", async () => {
  const { state, mount, request } = fixture("static-wan");
  mount();
  await advance();
  const button = screen.getByRole("button", { name: "Confirm settings" });
  button.focus();
  expect(button).toHaveFocus();
  vi.setSystemTime(start + 180_000);
  state.time = state.deadline;
  fireEvent.click(button);
  await advance();
  expect(button).toBeDisabled();
  expect(
    screen.getByRole("button", { name: "Restore previous settings" }),
  ).toBeDisabled();
  expect(request.mock.calls.some(([, init]) => init?.method === "POST")).toBe(
    false,
  );
});

it("keeps actions disabled during an outage and recovers on focus", async () => {
  const { mount, journal } = fixture("firewall");
  mount();
  await advance();
  journal.mockRejectedValueOnce(new Error("offline"));
  fireEvent(window, new Event("online"));
  await advance();
  expect(
    screen.getByText(/Unable to refresh the network transaction/),
  ).toBeVisible();
  expect(confirm()).toBeDisabled();
  expect(restore()).toBeDisabled();
  fireEvent.focus(window);
  await advance();
  expect(restore()).toBeEnabled();
});

it("keeps a fresh journal when the firewall form catches up with the new operation", async () => {
  const { state, mount, journal } = fixture("firewall");
  mount();
  await advance();
  expect(confirm()).toBeEnabled();
  journal.mockClear();
  state.formID = state.id = other;
  fireEvent(window, new Event("online"));
  expect(confirm()).toBeDisabled();
  await advance();
  expect(journal).toHaveBeenCalledTimes(1);
  expect(confirm()).toBeEnabled();
  expect(screen.getAllByRole("timer")).toHaveLength(2);
});
