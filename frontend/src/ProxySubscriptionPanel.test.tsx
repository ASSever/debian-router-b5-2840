import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ProxySubscriptionPanel from "./ProxySubscriptionPanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("renders a mixed report and clears the private subscription input", async () => {
  let imported = false;
  const fetchAPI = vi.fn<typeof fetch>(async (path, init) => {
    if (init?.method !== "POST" && !imported) {
      return Response.json({ imported: 0, rejected: 0, rows: [] });
    }
    if (path === "/api/proxy/subscription/check") {
      return Response.json({ status: "passed", elapsed_ms: 240 });
    }
    imported = true;
    return Response.json({
      id: "saved-id",
      imported: 1,
      rejected: 1,
      rows: [
        {
          line: 1,
          protocol: "hysteria2",
          warning: "provider_options_unverified",
        },
        { line: 2, error: "unsupported_protocol" },
      ],
    });
  });
  vi.stubGlobal("fetch", fetchAPI);
  render(<ProxySubscriptionPanel />);
  const input = screen.getByLabelText("Subscription URL or contents");
  fireEvent.change(input, {
    target: { value: "https://provider.example/private-token" },
  });
  await vi.waitFor(() =>
    expect(
      screen.getByRole("button", { name: "Import subscription" }),
    ).toBeEnabled(),
  );
  fireEvent.click(screen.getByRole("button", { name: "Import subscription" }));
  expect(await screen.findByText("1 imported · 1 rejected")).toBeVisible();
  expect(screen.getByText(/Unsupported protocol/)).toBeVisible();
  expect(screen.getByText("Connectivity unchecked.")).toBeVisible();
  expect(screen.getByText(/Provider-specific/)).toBeVisible();
  expect(input).toHaveValue("");
  expect(
    screen.queryByRole("button", { name: "Check server on line 2" }),
  ).toBeNull();
  fireEvent.click(
    screen.getByRole("button", { name: "Check server on line 1" }),
  );
  expect(
    await screen.findByText("HTTPS check passed in 240 ms."),
  ).toBeVisible();
  expect(fetchAPI).toHaveBeenCalledWith(
    "/api/proxy/subscription/check",
    expect.objectContaining({
      body: JSON.stringify({ line: 1, subscription_id: "saved-id" }),
    }),
  );
});

it("distinguishes identical labels and addresses a server by stable ID", async () => {
  const saved = {
    id: "rev",
    imported: 2,
    rejected: 0,
    sources: [
      { id: "one", name: "ISP" },
      { id: "two", name: "ISP" },
    ],
    rows: [
      { source_id: "one", line: 1, server_id: 401, protocol: "vless" },
      { source_id: "two", line: 1, server_id: 402, protocol: "vless" },
    ],
  };
  const api = vi.fn<typeof fetch>(async (path, init) =>
    String(path).endsWith("/batch")
      ? Response.json({ generation: "" })
      : init?.method === "POST"
        ? Response.json({ error: "server_in_use" }, { status: 409 })
        : Response.json(saved),
  );
  vi.stubGlobal("fetch", api);
  vi.stubGlobal("confirm", () => true);
  render(<ProxySubscriptionPanel />);
  expect(
    await screen.findByRole("option", { name: "ISP · one" }),
  ).toBeVisible();
  expect(screen.getByRole("option", { name: "ISP · two" })).toBeVisible();
  fireEvent.click(screen.getAllByText("Remove server")[1]);
  expect(await screen.findByRole("alert")).toHaveTextContent("active profile");
  expect(
    JSON.parse(
      String(
        api.mock.calls.find(([, init]) => init?.method === "POST")?.[1]?.body,
      ),
    ),
  ).toEqual({
    source_id: "two",
    server_id: 402,
    remove: true,
    revision: "rev",
  });
  expect(screen.getAllByText("Remove server")).toHaveLength(2);
});

it("stores URLs only by opt-in and schedules by source ID without redisplaying them", async () => {
  const saved = {
    id: "rev",
    imported: 1,
    rejected: 0,
    sources: [{ id: "one", name: "Feed", managed: true }],
    rows: [{ source_id: "one", line: 1, server_id: 401, protocol: "vless" }],
  };
  const api = vi.fn<typeof fetch>(async (path) =>
    Response.json(String(path).endsWith("/batch") ? { generation: "" } : saved),
  );
  vi.stubGlobal("fetch", api);
  render(<ProxySubscriptionPanel />);
  await screen.findByText("Connectivity unchecked.");
  expect(
    screen.getByLabelText("Save the HTTPS URL privately for refreshes"),
  ).not.toBeChecked();
  fireEvent.change(screen.getByLabelText("Subscription source"), {
    target: { value: "one" },
  });
  fireEvent.change(
    screen.getByLabelText("Interval in minutes (0 disables scheduling)"),
    { target: { value: "60" } },
  );
  fireEvent.click(screen.getByText("Save schedule"));
  await vi.waitFor(() =>
    expect(screen.getByText("Save schedule")).toBeEnabled(),
  );
  expect(
    JSON.parse(
      String(
        api.mock.calls.find(([, init]) => init?.method === "POST")?.[1]?.body,
      ),
    ),
  ).toEqual({
    source_id: "one",
    action: "schedule",
    interval_minutes: 60,
    revision: "rev",
  });
  expect(screen.getByLabelText("Subscription URL or contents")).toHaveValue("");
});

it("uses server IDs and ranks passed checks before fast failures", async () => {
  const ids = [281474976710661, 281474976710662];
  let result: unknown = { generation: "" };
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async (path, init) => {
      if (path === "/api/proxy/subscription/batch") {
        if (init?.method === "POST") {
          expect(JSON.parse(String(init.body))).toEqual({
            revision: "rev",
            servers: ids,
          });
          result = {
            generation: "generation",
            revision: "rev",
            target: "https://test.example",
            running: false,
            results: [
              {
                line: ids[0],
                status: "failed",
                reason: "timed_out",
                elapsed_ms: 1,
              },
              { line: ids[1], status: "passed", elapsed_ms: 245 },
            ],
          };
        }
        return Response.json(result);
      }
      return Response.json({
        id: "rev",
        imported: 2,
        rejected: 0,
        rows: ids.map((server_id, i) => ({
          server_id,
          line: i + 1,
          protocol: "vless",
        })),
      });
    }),
  );
  render(<ProxySubscriptionPanel />);
  for (const checkbox of await screen.findAllByRole("checkbox", {
    name: /#.*VLESS/,
  }))
    fireEvent.click(checkbox);
  fireEvent.click(screen.getByText("Check selected servers"));
  expect(
    (
      await screen.findByText(/HTTPS check passed in/, {
        selector: "li:not(.proxy-rows li)",
      })
    ).closest("ol")?.firstElementChild?.textContent,
  ).toContain("#2");
  expect(
    screen.getByText(/The check timed out/, { selector: "ol li" }),
  ).toBeVisible();
});

it("keeps a modified profile open while locking source updates", async () => {
  const api = vi.fn<typeof fetch>(async (path) =>
    String(path).endsWith("/profile")
      ? Response.json(
          { default: "direct", groups: [], rules: [] },
          { headers: { ETag: '"' + "a".repeat(64) + '"' } },
        )
      : Response.json({ imported: 0, rejected: 0, rows: [] }),
  );
  vi.stubGlobal("fetch", api);
  render(<ProxySubscriptionPanel />);
  await screen.findByText("No servers imported.");
  const input = screen.getByLabelText("Subscription URL or contents");
  fireEvent.change(input, { target: { value: "sample" } });
  fireEvent.click(screen.getByText("Edit proxy profile"));
  fireEvent.change(await screen.findByLabelText("Default destination"), {
    target: { value: "block" },
  });
  expect(screen.getByText("Import subscription")).toBeDisabled();
  expect(screen.getByText("Reload sources")).toBeDisabled();
  fireEvent.submit(input.closest("form")!);
  expect(api).toHaveBeenCalledTimes(2);
  expect(screen.getByLabelText("Default destination")).toHaveValue("block");
  fireEvent.click(screen.getByText("Cancel"));
  expect(input).toHaveValue("sample");
  expect(screen.getByText("Import subscription")).toBeEnabled();
});
it("rejects ambiguous stable ids and offers a safe reload after a read failure", async () => {
  const row = { line: 1, server_id: 401, protocol: "vless" };
  const api = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(
      Response.json({
        id: "old",
        imported: 2,
        rejected: 0,
        rows: [row, { ...row, line: 2 }],
      }),
    )
    .mockResolvedValueOnce(
      Response.json({ imported: 0, rejected: 0, rows: [] }),
    );
  vi.stubGlobal("fetch", api);
  render(<ProxySubscriptionPanel />);
  await screen.findByRole("alert");
  expect(screen.getByText("Edit proxy profile")).toBeDisabled();
  fireEvent.click(screen.getByText("Reload sources"));
  await screen.findByText("No servers imported.");
  expect(screen.getByText("Edit proxy profile")).toBeEnabled();
  expect(api).toHaveBeenCalledTimes(2);
});
