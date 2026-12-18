import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ProxyRoutingPanel from "./ProxyRoutingPanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("includes the subscription revision and reports a rolled back profile", async () => {
  const profile = { default: "direct", groups: [], rules: [] };
  const request = vi.fn<typeof fetch>(async (_, options) =>
    options?.method === "PUT"
      ? Response.json({ error: "proxy_apply_rolled_back" }, { status: 503 })
      : Response.json(profile),
  );
  vi.stubGlobal("fetch", request);
  render(<ProxyRoutingPanel subscriptionID="current-revision" />);
  fireEvent.click(screen.getByRole("button", { name: "Edit proxy profile" }));
  const editor = await screen.findByLabelText("Proxy profile (JSON)");
  expect(editor).toHaveValue(JSON.stringify(profile, null, 2));
  fireEvent.click(screen.getByRole("button", { name: "Apply proxy profile" }));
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
  const request = vi.fn<typeof fetch>(async (_, init) =>
    Response.json(init?.body ? JSON.parse(String(init.body)) : profile),
  );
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
  expect(screen.getByText("Apply proxy profile")).toBeDisabled();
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
  fireEvent.click(screen.getByText("Apply proxy profile"));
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
    Response.json({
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
