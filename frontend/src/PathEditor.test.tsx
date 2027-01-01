import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import PathEditor, { DevicePaths } from "./PathEditor";
import { affected, empty, offline, preview, stale } from "./pathDraft";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const key = "blue/02:00:00:00:00:01";
const g = { id: "g1", name: "Both", members: [key] };
const rule = {
  id: "r1",
  source: "group:g1",
  destination: "first.test",
  protocol: "tcp",
  profile: "direct",
};
const second = { ...rule, id: "r2", destination: "before.test" };
const policy = { groups: [g], rules: [rule, second], aliases: [] };
const initial = {
  generation: 0,
  shared: false,
  deadline: 0,
  revision: "a".repeat(32),
  devices: [key],
  destinations: ["first.test", "before.test"],
  policy,
  at: 400,
  allowed: 0,
  denied: 0,
  forecast: [
    {
      source: key,
      packet: {
        source: "192.0.2.3",
        destination: "198.51.100.1",
        protocol: "tcp",
        port: 80,
      },
      path: "direct",
      reason: "selected",
      rule: "r1",
      matches: ["r1"],
      until: 425,
    },
  ],
};
it("lists old and new members including indirect changes and removals", () => {
  const other = "blue/02:00:00:00:00:02";
  const devices = [key, other, "blue/02:00:00:00:00:03"];
  const shared = { ...policy, groups: [{ ...g, members: [key, other] }] };
  expect(affected(policy, shared, devices)).toEqual([key, other]);
  expect(affected(shared, policy, devices)).toEqual([key, other]);
  expect(
    affected(shared, { ...shared, rules: [second, rule] }, devices),
  ).toEqual([key, other]);
  expect(affected(shared, shared, devices)).toEqual([]);
});

it("uses the bound group in a device card and links exactly to the rule", async () => {
  const fetch = vi.fn().mockResolvedValueOnce(Response.json(initial));
  vi.stubGlobal("fetch", fetch);
  render(<DevicePaths device={key} />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Find isolated rules for this device"));
  expect(await screen.findByText(/r1 ·/)).toHaveAttribute(
    "href",
    "/routing#path-rule-r1",
  );
  expect(fetch).toHaveBeenCalledTimes(1);
});
it("distinguishes display order, approval and conflicting changes", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(initial))
    .mockResolvedValueOnce(
      Response.json({
        ...initial,
        shared: true,
        receipt: "b".repeat(32),
        expires: 420,
      }),
    )
    .mockResolvedValueOnce(Response.json({}, { status: 409 }));
  vi.stubGlobal("fetch", fetch);
  const { container } = render(<PathEditor />);
  fireEvent.click(screen.getByText("Read path rules"));
  await screen.findByText("#1 · r1");
  const sort = screen.getByLabelText("Sort by destination for viewing only");
  fireEvent.click(sort);
  expect(container.querySelector("[data-rule]")).toHaveAttribute(
    "data-rule",
    "r2",
  );
  expect(screen.getAllByText("Move up")[0]).toBeDisabled();
  expect(screen.queryByText("Discard copy")).toBeNull();
  fireEvent.click(sort);
  fireEvent.click(screen.getAllByText("Move up")[1]);
  await waitFor(() =>
    expect(container.querySelector("#path-rule-r2")).toHaveFocus(),
  );
  expect(fetch).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText("Forecast and compare"));
  const apply = await screen.findByText("Apply reviewed rules");
  expect(screen.getByText("Change order")).toBeVisible();
  fireEvent.click(screen.getByLabelText(/Replace this session/));
  expect(apply).toBeDisabled();
  fireEvent.click(screen.getByLabelText(/I checked the impact/));
  fireEvent.click(apply);
  expect(await screen.findByText(stale, { exact: false })).toBeVisible();
  expect(screen.queryByText("Apply reviewed rules")).toBeNull();
  const body = JSON.parse(fetch.mock.calls[2][1].body);
  expect(body.policy.rules).toEqual([second, rule]);
  expect(body).toMatchObject({
    mode: "apply",
    confirm: true,
    shared: true,
    revision: initial.revision,
  });
  expect(preview(policy, empty).deletions).toBe(3);
});
it("drops the forecast and old counters after losing the owner", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(initial))
    .mockResolvedValueOnce(Response.json({}, { status: 503 }));
  vi.stubGlobal("fetch", fetch);
  render(<PathEditor />);
  fireEvent.click(screen.getByText("Read path rules"));
  await screen.findByText("Forecast for a new flow");
  fireEvent.click(screen.getByText("Read path rules"));
  expect(await screen.findByText(offline, { exact: false })).toBeVisible();
  expect(screen.queryByText("Forecast for a new flow")).toBeNull();
  expect(screen.queryByText(/Applied generation/)).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
});

it("rejects a forecast bound to a different generation without a retry", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(initial))
    .mockResolvedValueOnce(
      Response.json({
        ...initial,
        generation: 1,
        shared: true,
        receipt: "9".repeat(32),
        expires: 414,
      }),
    );
  vi.stubGlobal("fetch", fetch);
  render(<PathEditor />);
  fireEvent.click(screen.getByText("Read path rules"));
  fireEvent.click(await screen.findByText("Clear the copy"));
  fireEvent.click(screen.getByText("Forecast and compare"));
  expect(await screen.findByRole("alert")).toHaveTextContent(stale);
  expect(screen.queryByText("Apply reviewed rules")).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
});
it("checks expiration at click time and ignores wall clock changes", async () => {
  let time = 0;
  const stable = vi.spyOn(performance, "now").mockImplementation(() => time);
  try {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json(initial))
      .mockResolvedValueOnce(
        Response.json({
          ...initial,
          shared: true,
          receipt: "9".repeat(32),
          expires: 414,
        }),
      );
    vi.stubGlobal("fetch", fetch);
    render(<PathEditor />);
    fireEvent.click(screen.getByText("Read path rules"));
    fireEvent.click(await screen.findByText("Clear the copy"));
    fireEvent.click(screen.getByText("Forecast and compare"));
    const submit = await screen.findByText("Apply reviewed rules");
    fireEvent.click(screen.getByLabelText(/I checked the impact/));
    fireEvent.click(screen.getByLabelText(/Replace this session/));
    expect(submit).toBeEnabled();
    time = 14500;
    fireEvent.click(submit);
    expect(screen.queryByText("Apply reviewed rules")).toBeNull();
    expect(fetch).toHaveBeenCalledTimes(2);
  } finally {
    stable.mockRestore();
  }
});
