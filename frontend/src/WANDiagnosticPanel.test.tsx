import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import WANDiagnosticPanel from "./WANDiagnosticPanel";
import { wanStatusRefreshMs } from "./wanStatus";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const observed = "2026-12-15T12:00:00Z";
const status = {
  observed_at: observed,
  protocol: "dhcp",
  state: "leased",
  physical_device: "enp1s0",
  effective_device: "enp1s0",
  carrier: true,
  speed_mbps: 1000,
  ipv4: {
    addresses: ["100.76.10.100/24"],
    gateways: ["100.76.10.1"],
    dns: ["100.76.10.1"],
    default_route: true,
  },
  ipv6: { addresses: [], gateways: [], dns: [], default_route: false },
  ipv4_scope: "cgnat",
  public_ipv4_status: "unknown",
  internet: "unknown",
};

it("shows CGNAT and opts in to a public observation for exactly one probe", async () => {
  const request = vi.fn(async (path: string) => {
    if (path.endsWith("/status")) return Response.json(status);
    const optIn = path.endsWith("?public_ipv4=1");
    return Response.json({
      ...status,
      result: "online",
      internet: "up",
      checks: [],
      public_ipv4: optIn ? "93.184.215.14" : undefined,
    });
  });
  vi.stubGlobal("fetch", request);
  const onChecked = vi.fn();
  render(<WANDiagnosticPanel active onChecked={onChecked} />);
  expect(await screen.findByText(/Shared IPv4 \(CGNAT\)/)).toBeVisible();
  expect(screen.getByText("Unknown")).toBeVisible();
  const button = screen.getByRole("button", { name: "Run WAN diagnostics" });
  fireEvent.click(button);
  expect(await screen.findByText("Internet up")).toBeVisible();
  expect(request.mock.calls[1][0]).toBe("/api/network/wan/diagnostic");
  expect(onChecked.mock.lastCall?.[0].publicIPv4).toBeUndefined();
  const checkbox = screen.getByRole("checkbox");
  fireEvent.click(checkbox);
  fireEvent.click(button);
  expect(await screen.findByText("93.184.215.14")).toBeVisible();
  expect(request.mock.calls[2][0]).toBe(
    "/api/network/wan/diagnostic?public_ipv4=1",
  );
  expect(checkbox).not.toBeChecked();
  expect(onChecked).toHaveBeenLastCalledWith({
    status: "up",
    publicIPv4: "93.184.215.14",
    checkedAt: expect.any(Date),
  });
});

it("marks a previous diagnosis stale when management sees WAN go down", async () => {
  let link = true;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string) => {
      if (path.endsWith("/status"))
        return Response.json(
          link
            ? status
            : {
                ...status,
                observed_at: "2026-12-15T12:00:30Z",
                carrier: false,
                state: "link_down",
                internet: "down",
                last_error: "link_down",
              },
        );
      return Response.json({
        ...status,
        result: "online",
        internet: "up",
        checks: [],
      });
    }),
  );
  vi.useFakeTimers();
  render(<WANDiagnosticPanel active onChecked={vi.fn()} />);
  await act(async () => {});
  fireEvent.click(screen.getByRole("button", { name: "Run WAN diagnostics" }));
  await act(async () => {});
  expect(screen.getByText("Internet up")).toBeVisible();
  link = false;
  await act(async () => {
    await vi.advanceTimersByTimeAsync(wanStatusRefreshMs);
  });
  expect(screen.getByText("Internet down")).toBeVisible();
  expect(screen.getByText(/Stale diagnostic result/)).toBeVisible();
});

it("clears the previous manual answer on failure and cancels an outstanding check on leave", async () => {
  let sent = 0,
    signal: AbortSignal | null | undefined;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      if (path.endsWith("/status")) return Response.json(status);
      sent++;
      if (sent === 1)
        return Response.json({
          ...status,
          checks: [{ name: "dns", status: "failed" }],
          result: "dns_failed",
          internet: "down",
        });
      if (sent === 2) return new Response(null, { status: 503 });
      signal = init.signal;
      return new Promise<Response>((_, reject) =>
        signal?.addEventListener("abort", () => reject(new Error())),
      );
    }),
  );
  const observed = vi.fn();
  const view = render(<WANDiagnosticPanel active onChecked={observed} />);
  await screen.findByText(/Link detected/);
  const button = screen.getByRole("button", { name: "Run WAN diagnostics" });
  expect(sent).toBe(0);
  fireEvent.click(button);
  await screen.findByText("WAN DNS resolution failed");
  fireEvent.click(button);
  await screen.findByText("WAN diagnostics are unavailable.");
  expect(screen.queryByText("WAN DNS resolution failed")).toBeNull();
  expect(screen.getByText("Internet status unknown")).toBeVisible();
  fireEvent.click(button);
  await screen.findByText("Checking WAN…");
  view.unmount();
  expect(signal?.aborted).toBe(true);
  expect(observed).toHaveBeenCalledTimes(1);
});
