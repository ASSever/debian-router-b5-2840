import { NetworkTransactionContext } from "./networkTransaction";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import FirewallPanel from "./FirewallPanel";
import RoutingPanel from "./RoutingPanel";

const firewall = "/api/network/firewall";
const routing = "/api/network/routing";
const empty = {
  config: { ipv6: null, routes: [] },
  observed_routes: [],
  ipv6_active: false,
};
const button = (name: string) => screen.getByRole("button", { name });
const retry = "Refresh firewall status";
const routes = "Refresh routing data";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it("recovers the hidden dependency by GET and leaves focus on the same button", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(new Response("", { status: 503 }))
    .mockResolvedValueOnce(Response.json({ enabled: false }))
    .mockResolvedValueOnce(Response.json(empty));
  vi.stubGlobal("fetch", send);
  render(<FirewallPanel routing />);
  expect(screen.getByRole("status")).toHaveTextContent(
    "Loading firewall status",
  );
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Firewall status is unavailable.",
  );
  const action = button(retry);
  expect(action).toBeVisible();
  action.focus();
  fireEvent.click(action);
  expect(
    await screen.findByText("No routes in the kernel table."),
  ).toBeVisible();
  expect(action).toHaveFocus();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(send.mock.calls.map(([url, opts]) => [url, opts?.method])).toEqual([
    [firewall, "GET"],
    [firewall, "GET"],
    [routing, "GET"],
  ]);
});

it.each([
  [401, "Sign in again."],
  [403, "You do not have permission"],
] as const)(
  "separates status %i from a retryable failure",
  async (status, text) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("private response", { status })),
    );
    render(<FirewallPanel routing />);
    expect(await screen.findByRole("alert")).toHaveTextContent(text);
    expect(screen.queryByRole("button", { name: retry })).toBeNull();
    expect(screen.queryByText(/private response/)).toBeNull();
  },
);

it("respects Retry-After without scheduling a request", async () => {
  vi.useFakeTimers();
  const send = vi.fn(
    async () =>
      new Response("", { status: 429, headers: { "Retry-After": "2" } }),
  );
  vi.stubGlobal("fetch", send);
  render(<FirewallPanel routing />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByRole("alert")).toHaveTextContent("Too many requests");
  const action = button(retry);
  expect(action).toBeDisabled();
  fireEvent.click(action);
  await act(() => vi.advanceTimersByTimeAsync(1999));
  expect(action).toBeDisabled();
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(action).toBeEnabled();
  expect(send).toHaveBeenCalledTimes(1);
});

it("retries routing alone after a failed first load, preserving the firewall", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ enabled: false }))
    .mockResolvedValueOnce(new Response("", { status: 503 }))
    .mockResolvedValueOnce(Response.json(empty));
  vi.stubGlobal("fetch", send);
  render(<FirewallPanel routing />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load routing settings.",
  );
  fireEvent.click(button(routes));
  expect(
    await screen.findByText("No routes in the kernel table."),
  ).toBeVisible();
  expect(send.mock.calls.map(([url]) => url)).toEqual([
    firewall,
    routing,
    routing,
  ]);
});

it("preserves drafts, drops stale observations and blocks writes until recovery", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(empty))
    .mockResolvedValueOnce(new Response("", { status: 503 }))
    .mockResolvedValueOnce(Response.json(empty));
  vi.stubGlobal("fetch", send);
  render(<RoutingPanel readOnly={false} onPending={vi.fn()} />);
  fireEvent.click(await screen.findByLabelText("Enable static IPv6"));
  const field = screen.getByLabelText("WAN IPv6 address / prefix");
  fireEvent.change(field, { target: { value: "fd00::7/64" } });
  fireEvent.click(button(routes));
  expect(await screen.findByRole("alert")).toHaveTextContent("out of date");
  expect(button("Apply routing temporarily")).toBeDisabled();
  fireEvent.click(button(routes));
  await waitFor(() =>
    expect(button("Apply routing temporarily")).toBeEnabled(),
  );
  expect(field).toHaveValue("fd00::7/64");
  expect(send).toHaveBeenCalledTimes(3);
});

it("never resends an unsuccessful mutation when the read is retried", async () => {
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ enabled: false, wan: "wan" }))
    .mockResolvedValueOnce(
      Response.json({ error: "firewall_unavailable" }, { status: 503 }),
    )
    .mockResolvedValueOnce(Response.json({ enabled: false, wan: "wan" }));
  vi.stubGlobal("fetch", send);
  render(<FirewallPanel />);
  await waitFor(() =>
    expect(button("Apply firewall and NAT temporarily")).toBeEnabled(),
  );
  fireEvent.click(button("Apply firewall and NAT temporarily"));
  expect(await screen.findByRole("alert")).toBeVisible();
  fireEvent.click(button(retry));
  await waitFor(() => expect(send).toHaveBeenCalledTimes(3));
  expect(send.mock.calls.map(([, opts]) => opts?.method)).toEqual([
    "GET",
    "POST",
    "GET",
  ]);
});

it("ignores an old non-cooperative read that fails after a newer revision", async () => {
  let finish!: () => void;
  const late = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const first = Response.json({});
  const parsing = vi.spyOn(first, "json").mockImplementation(async () => {
    await late;
    throw new Error("old");
  });
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(first)
    .mockResolvedValueOnce(Response.json({ enabled: false, wan: "wan-new" }));
  vi.stubGlobal("fetch", send);
  const panel = (stage: "confirmed" | "rolled-back") => (
    <NetworkTransactionContext.Provider
      value={{
        active: false,
        blocked: false,
        refresh: vi.fn(),
        clock: {
          current: true,
          seconds: 0,
          canAct: () => false,
          transaction: {
            id: "a".repeat(32),
            kind: "routing",
            stage,
            deadline: new Date().toISOString(),
          },
        },
      }}
    >
      <FirewallPanel />
    </NetworkTransactionContext.Provider>
  );
  const view = render(panel("confirmed"));
  await waitFor(() => expect(parsing).toHaveBeenCalledOnce());
  view.rerender(panel("rolled-back"));
  expect(await screen.findByText("WAN wan-new")).toBeVisible();
  await act(async () => {
    finish();
    await late;
  });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("WAN wan-new")).toBeVisible();
  expect(send).toHaveBeenCalledTimes(2);
});

it("recovers only the missing rule set and keeps typed text on a counter refresh", async () => {
  const send = vi.fn<typeof fetch>(async (url) => {
    if (url === firewall) return Response.json({ enabled: true });
    if (url === routing) return Response.json(empty);
    return Response.json({
      rules: { forwards: [], allow: [], block: [] },
      counters: null,
    });
  });
  let first = true;
  const fetchRules = vi.fn<typeof fetch>(async (url, options) => {
    if (url === firewall + "/rules" && first) {
      first = false;
      return new Response("", { status: 503 });
    }
    return send(url, options);
  });
  vi.stubGlobal("fetch", fetchRules);
  render(<FirewallPanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load firewall rules.",
  );
  const action = await screen.findByRole("button", {
    name: "Reload firewall rules",
  });
  action.focus();
  fireEvent.click(action);
  const allow = await screen.findByRole("textbox", { name: "Allow" });
  expect(action).toHaveFocus();
  fireEvent.change(allow, { target: { value: "192.0.2.0/24" } });
  fireEvent.click(button("Refresh counters"));
  await waitFor(() =>
    expect(button("Apply firewall rules temporarily")).toBeEnabled(),
  );
  expect(allow).toHaveValue("192.0.2.0/24");
  expect(fetchRules.mock.calls.map(([url]) => url)).toEqual([
    firewall,
    firewall + "/rules",
    routing,
    firewall + "/rules",
    firewall + "/rules",
  ]);
});
