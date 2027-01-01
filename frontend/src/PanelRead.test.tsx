import AuthProvider from "./AuthProvider";
import { useAuth } from "./auth";
import LANNeighborsPanel from "./LANNeighborsPanel";
import { exchange } from "./pathDraft";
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
  revision: "f".repeat(64),
  config: { ipv6: null, routes: [] },
  observed_routes: [],
  ipv6_active: false,
};
const button = (name: string) => screen.getByRole("button", { name });
const retry = "Refresh firewall status";
const routes = "Refresh routing data";

afterEach(() => {
  Reflect.deleteProperty(document, "hidden");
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
  render(
    <NetworkTransactionContext.Provider
      value={{ active: false, blocked: false, refresh: vi.fn() }}
    >
      <FirewallPanel />
    </NetworkTransactionContext.Provider>,
  );
  await waitFor(() =>
    expect(button("Apply firewall and NAT temporarily")).toBeEnabled(),
  );
  fireEvent.click(button("Apply firewall and NAT temporarily"));
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(button("Apply firewall and NAT temporarily")).toBeDisabled();
  fireEvent.click(button(retry));
  await waitFor(() =>
    expect(button("Apply firewall and NAT temporarily")).toBeEnabled(),
  );
  expect(send).toHaveBeenCalledTimes(3);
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
  expect(await screen.findByText("wan-new")).toBeVisible();
  await act(async () => {
    finish();
    await late;
  });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("wan-new")).toBeVisible();
  expect(send).toHaveBeenCalledTimes(2);
});

it("recovers only the missing rule set and keeps typed text on a counter refresh", async () => {
  const send = vi.fn<typeof fetch>(async (url) => {
    if (url === firewall) return Response.json({ enabled: true });
    if (url === routing) return Response.json(empty);
    return Response.json({
      rules: { revision: "a".repeat(64), forwards: [], allow: [], block: [] },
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
  render(
    <NetworkTransactionContext.Provider
      value={{ active: false, blocked: false, refresh: vi.fn() }}
    >
      <FirewallPanel />
    </NetworkTransactionContext.Provider>,
  );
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
    firewall + "/rules",
    firewall + "/rules",
  ]);
});

it("replaces a hidden in-flight read once, ignoring its late success", async () => {
  const now = new Date().toISOString();
  function snapshot(address: string) {
    return {
      interface: "example",
      observed_at: now,
      truncated: false,
      entries: [{ address, ifindex: 1, state: "stale" }],
    };
  }
  let ready!: () => void;
  const delayed = new Promise<void>((resolve) => {
    ready = resolve;
  });
  const parsing = vi.fn(async () => {
    await delayed;
    return snapshot("192.0.2.1");
  });
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Object.assign(Response.json({}), { json: parsing }))
    .mockResolvedValueOnce(Response.json(snapshot("192.0.2.2")));
  vi.stubGlobal("fetch", send);
  render(<LANNeighborsPanel />);
  await waitFor(() => expect(parsing).toHaveBeenCalledOnce());
  function hidden(hidden: boolean) {
    Object.defineProperty(document, "hidden", {
      value: hidden,
      configurable: true,
    });
    document.dispatchEvent(new Event("visibilitychange"));
  }
  hidden(true);
  expect(send.mock.calls[0][1]?.signal?.aborted).toBe(true);
  expect(send).toHaveBeenCalledOnce();
  hidden(false);
  hidden(false);
  expect(await screen.findByText("192.0.2.2")).toBeVisible();
  await act(async () => {
    ready();
    await delayed;
  });
  expect(screen.queryByText("192.0.2.1")).toBeNull();
  hidden(true);
  hidden(false);
  expect(send).toHaveBeenCalledTimes(2);
});

it("keeps the previous observation when the next payload is malformed and hides it on denial", async () => {
  const initial = {
    interface: "example",
    observed_at: new Date().toISOString(),
    entries: [],
    truncated: false,
  };
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(initial))
    .mockResolvedValueOnce(Response.json({ ...initial, entries: [null] }))
    .mockResolvedValueOnce(
      Response.json({ ...initial, observed_at: "invalid" }),
    )
    .mockResolvedValueOnce(new Response("", { status: 403 }));
  vi.stubGlobal("fetch", send);
  render(<LANNeighborsPanel />);
  expect(
    await screen.findByText("No LAN neighbors in the router cache."),
  ).toBeVisible();
  for (const status of [2, 3]) {
    fireEvent.click(button("Refresh neighbors"));
    expect(await screen.findByRole("alert")).toHaveTextContent("out of date");
    expect(screen.getByText(/example/)).toBeVisible();
    expect(send).toHaveBeenCalledTimes(status);
  }
  fireEvent.click(button("Refresh neighbors"));
  expect(await screen.findByRole("alert")).toHaveTextContent("permission");
  expect(screen.queryByText(/example/)).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
});

it("cancels a queued POST read before transmission and never schedules a write", async () => {
  Object.defineProperty(document, "hidden", {
    value: true,
    configurable: true,
  });
  const request = vi.fn(async () => new Response("", { status: 409 }));
  const controller = new AbortController();
  const read = exchange(request, controller.signal, { mode: "read" });
  expect(request).not.toHaveBeenCalled();
  controller.abort();
  await expect(read).rejects.toMatchObject({ kind: "aborted" });
  Reflect.deleteProperty(document, "hidden");
  document.dispatchEvent(new Event("visibilitychange"));
  expect(request).not.toHaveBeenCalled();
});

it("does not restore access from a session probe started before a panel reported 401", async () => {
  let release!: () => void;
  const hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  const granted = () =>
    Response.json({ authenticated: true, must_change_password: false });
  const send = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(granted())
    .mockImplementationOnce(async () => {
      await hold;
      return granted();
    })
    .mockResolvedValueOnce(new Response("", { status: 401 }));
  vi.stubGlobal("fetch", send);
  function State() {
    const { access, api } = useAuth();
    return (
      <button
        onClick={() =>
          void api("/api/network/lan/neighbors").catch(() => undefined)
        }
      >
        {access}
      </button>
    );
  }
  render(
    <AuthProvider>
      <State />
    </AuthProvider>,
  );
  const action = await screen.findByText("signed-in");
  fireEvent.focus(window);
  await waitFor(() => expect(send).toHaveBeenCalledTimes(2));
  fireEvent.click(action);
  expect(await screen.findByText("signed-out")).toBeVisible();
  await act(async () => {
    release();
    await hold;
  });
  expect(action).toHaveTextContent("signed-out");
  expect(send).toHaveBeenCalledTimes(3);
});
