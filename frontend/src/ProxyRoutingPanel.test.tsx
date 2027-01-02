import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ProxyRoutingPanel from "./ProxyRoutingPanel";

const tag = '"' + "a".repeat(64) + '"';
function saved(data: unknown) {
  return Response.json(data, { headers: { ETag: tag } });
}
function confirmApply() {
  fireEvent.click(screen.getByText("Review proxy profile"));
  fireEvent.click(screen.getByText("Apply proxy profile"));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("includes the subscription revision and reports a rolled back profile", async () => {
  const profile = { default: "direct", groups: [], rules: [] };
  const request = vi.fn<typeof fetch>(async (_, options) =>
    options?.method === "PUT"
      ? Response.json({ error: "proxy_apply_rolled_back" }, { status: 503 })
      : saved(profile),
  );
  vi.stubGlobal("fetch", request);
  render(<ProxyRoutingPanel subscriptionID="current-revision" />);
  fireEvent.click(screen.getByRole("button", { name: "Edit proxy profile" }));
  const editor = await screen.findByLabelText("Proxy profile (JSON)");
  expect(editor).toHaveValue(JSON.stringify(profile, null, 2));
  confirmApply();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "The previous proxy profile was restored",
  );
  expect(request).toHaveBeenCalledWith(
    "/api/proxy/profile",
    expect.objectContaining({
      body: JSON.stringify({ ...profile, subscription_id: "current-revision" }),
    }),
  );
});

it("previews the first matching rule, reorders and applies without exposing server secrets", async () => {
  const profile = {
    default: "direct",
    groups: [{ name: "pool", members: [2, 4], selected: 2 }],
    rules: [
      { match: "suffix", domain: "example.org", target: "block" },
      { match: "exact", domain: "www.example.org", target: "group:pool" },
    ],
  };
  let applied: unknown = profile;
  const request = vi.fn<typeof fetch>(async (_, init) => {
    if (init?.body) applied = JSON.parse(String(init.body));
    return saved(applied);
  });
  vi.stubGlobal("fetch", request);
  render(
    <ProxyRoutingPanel
      subscriptionID="rev"
      servers={[{ line: 2 }, { line: 4 }]}
    />,
  );
  fireEvent.click(screen.getByText("Edit proxy profile"));
  const editor = await screen.findByLabelText("Proxy profile (JSON)");
  expect(editor).toHaveValue(JSON.stringify(profile, null, 2));
  fireEvent.change(editor, {
    target: { value: JSON.stringify({ ...profile, credential: "forbidden" }) },
  });
  fireEvent.click(screen.getByText("Import into form"));
  expect(screen.getByRole("alert")).toBeInTheDocument();
  expect(screen.getByText("Review proxy profile")).toBeDisabled();
  fireEvent.change(editor, { target: { value: JSON.stringify(profile) } });
  fireEvent.click(screen.getByText("Import into form"));
  fireEvent.change(screen.getByLabelText("Preview domain"), {
    target: { value: "WWW.example.org." },
  });
  expect(screen.getByText("Domain rule 1 → block")).toBeInTheDocument();
  fireEvent.click(screen.getAllByText("Move up")[1]);
  expect(screen.getByText("Domain rule 1 → group:pool")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Active member"), {
    target: { value: "4" },
  });
  confirmApply();
  expect(await screen.findByText("Proxy profile applied.")).toBeInTheDocument();
  expect(JSON.parse(String(request.mock.calls[1][1]?.body))).toEqual({
    ...profile,
    groups: [{ ...profile.groups[0], selected: 4 }],
    rules: [...profile.rules].reverse(),
    subscription_id: "rev",
  });
});

it("never silently binds a saved group to a replacement subscription", async () => {
  const request = vi.fn(async () =>
    saved({
      default: "group:old",
      groups: [{ name: "old", members: [2], selected: 2 }],
      rules: [],
      subscription_id: "previous",
    }),
  );
  vi.stubGlobal("fetch", request);
  render(<ProxyRoutingPanel subscriptionID="new" servers={[{ line: 2 }]} />);
  fireEvent.click(screen.getByText("Edit proxy profile"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Reload the subscription",
  );
  fireEvent.click(screen.getByText("Start a new draft"));
  expect(screen.getByLabelText("Default destination")).toHaveValue("direct");
  expect(request).toHaveBeenCalledTimes(1);
});

it("requires a revision before editing and never repeats a write after losing its response", async () => {
  const profile = { default: "direct", groups: [], rules: [] };
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(profile))
    .mockResolvedValueOnce(saved(profile))
    .mockRejectedValueOnce(new Error());
  vi.stubGlobal("fetch", request);
  render(<ProxyRoutingPanel subscriptionID="rev" />);
  fireEvent.click(screen.getByText("Edit proxy profile"));
  expect(await screen.findByRole("alert")).toHaveTextContent("unavailable");
  fireEvent.click(screen.getByText("Edit proxy profile"));
  await screen.findByText("Review proxy profile");
  confirmApply();
  expect(await screen.findByRole("alert")).toHaveTextContent("Result unknown");
  expect(screen.getByText("Review proxy profile")).toBeDisabled();
  expect(new Headers(request.mock.calls[2][1]?.headers).get("If-Match")).toBe(
    tag,
  );
  expect(request).toHaveBeenCalledTimes(3);
});
it("does not claim success if readback selects a different destination", async () => {
  const profile = { default: "direct", groups: [], rules: [] };
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(saved(profile))
    .mockResolvedValueOnce(saved(profile))
    .mockResolvedValueOnce(saved({ ...profile, default: "block" }));
  vi.stubGlobal("fetch", request);
  render(<ProxyRoutingPanel subscriptionID="rev" />);
  fireEvent.click(screen.getByText("Edit proxy profile"));
  await screen.findByText("Review proxy profile");
  confirmApply();
  expect(await screen.findByRole("alert")).toHaveTextContent("Result unknown");
  expect(screen.queryByText("Proxy profile applied.")).toBeNull();
  expect(request).toHaveBeenCalledTimes(3);
});
