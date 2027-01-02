import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, it, expect, vi } from "vitest";
import ZapretPanel from "./ZapretPanel";
import { parseExclusions } from "./zapret";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const initial = {
  profile: "alt11",
  revision: "a".repeat(64),
  compatible: true,
  exceptions: [] as string[],
  active: false,
  enabled: false,
  queued: false,
  lan: "lan",
  wan: "wan",
  packets: 0,
};
const active = {
  ...initial,
  active: true,
  enabled: true,
  queued: true,
  revision: "b".repeat(64),
};
async function open(...steps: Array<typeof initial | Response | Error>) {
  const fetch = vi.fn<typeof globalThis.fetch>(async () => {
    const step = steps.shift();
    if (!step || step instanceof Error) throw new Error();
    return step instanceof Response ? step : Response.json(step);
  });
  vi.stubGlobal("fetch", fetch);
  render(<ZapretPanel />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Reload Zapret status"));
  await screen.findByRole("combobox");
  return fetch;
}
it("requires approval and passes only the observed revision to enable", async () => {
  const fetch = await open(initial, active, { ...active, packets: 8 });
  const button = screen.getByText("Enable Zapret");
  expect(button).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(button);
  expect(fetch).toHaveBeenCalledTimes(1);
  const confirm = screen.getByText("Confirm start");
  fireEvent.click(confirm);
  fireEvent.click(confirm);
  expect(await screen.findByText("Disable Zapret")).toBeEnabled();
  expect(screen.getByText("Zapret change verified.")).toBeVisible();
  expect(fetch).toHaveBeenCalledTimes(3);
  expect(fetch).toHaveBeenNthCalledWith(
    2,
    "/api/zapret/enable",
    expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ revision: initial.revision }),
    }),
  );
  expect(fetch).toHaveBeenLastCalledWith(
    "/api/zapret/status",
    expect.anything(),
  );
});
it("flags the original line and counts LF, ASCII, prefixes, names and duplicates", () => {
  for (const bad of [
    "foo",
    "*.invalid",
    "203.0.113.1",
    "^203.0.113.2",
    "a.ч",
    "K.org",
    "^a.org^",
    "a".repeat(64) + ".org",
    "foo..org",
  ]) {
    expect(parseExclusions("a.org\n \n" + bad).line).toBe(3);
  }
  expect(parseExclusions("x.org\nX.ORG").line).toBe(2);
  expect(parseExclusions(" A.ORG\n ^A.ORG\n").entries).toEqual([
    "a.org",
    "^a.org",
  ]);
  const all = Array.from(
    { length: 128 },
    (_, i) => String(i).padStart(59, "a") + ".org",
  );
  expect(parseExclusions(all.join("\n")).entries.length).toBe(128);
  expect(parseExclusions(all.join("\n") + "\nx.org").line).toBe(129);
  expect(parseExclusions("^" + all.join("\n")).line).toBe(128);
});
it("keeps the active draft, prevents accidental stop and shows a failed restart", async () => {
  const fetch = await open(
    active,
    Response.json({ error: "zapret_rolled_back" }, { status: 503 }),
    active,
  );
  fireEvent.change(screen.getByRole("combobox"), {
    target: { value: "alt11-tcp" },
  });
  expect(screen.getByText("Disable Zapret")).toBeDisabled();
  fireEvent.click(screen.getByText("Review traffic profile"));
  expect(screen.getByText(/Applying restarts/)).toBeVisible();
  fireEvent.click(screen.getByText("Apply traffic profile"));
  expect(await screen.findByRole("alert")).toHaveTextContent("was restored");
  expect(screen.getByRole("combobox")).toHaveValue("alt11-tcp");
  expect(screen.getByText("Review traffic profile")).toBeDisabled();
  expect(fetch).toHaveBeenCalledTimes(3);
});
it("keeps stop available for an incompatible active service", async () => {
  const fetch = await open({ ...active, compatible: false }, initial, initial);
  expect(screen.getByRole("combobox")).toBeDisabled();
  fireEvent.click(screen.getByText("Disable Zapret"));
  fireEvent.click(screen.getByText("Confirm stop"));
  await screen.findByText("Zapret change verified.");
  expect(fetch).toHaveBeenNthCalledWith(
    2,
    "/api/zapret/disable",
    expect.objectContaining({
      body: JSON.stringify({ revision: active.revision }),
    }),
  );
});
it("submits clear only after review and verifies against a fresh revision", async () => {
  const fetch = await open({ ...initial, exceptions: ["a.org"] }, initial, {
    ...initial,
    revision: "c".repeat(64),
  });
  fireEvent.change(screen.getByRole("textbox"), { target: { value: "" } });
  fireEvent.click(screen.getByText("Review exclusions"));
  expect(screen.getByText("This clears all saved exclusions.")).toBeVisible();
  fireEvent.click(screen.getByText("Save exclusions"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "differ from the reply",
  );
  expect(fetch).toHaveBeenNthCalledWith(
    2,
    "/api/zapret/exceptions",
    expect.objectContaining({
      body: JSON.stringify({ revision: initial.revision, clear: true }),
    }),
  );
  expect(screen.queryByText("Zapret change verified.")).toBeNull();
});
it("never resends or reports success on a lost response, even if the change is visible", async () => {
  const fetch = await open(initial, Error(), active);
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByText("Enable Zapret"));
  fireEvent.click(screen.getByText("Confirm start"));
  expect(await screen.findByRole("alert")).toHaveTextContent("not confirmed");
  expect(screen.getByText("Disable Zapret")).toBeDisabled();
  expect(fetch).toHaveBeenCalledTimes(3);
});
it("rejects malformed or unreadable status and permits explicit retry", async () => {
  const fetch = await open(initial, { ...initial, revision: "" }, initial);
  fireEvent.click(screen.getByText("Reload Zapret status"));
  expect(await screen.findByRole("alert")).toHaveTextContent("unavailable");
  expect(screen.getByRole("combobox")).toBeDisabled();
  fireEvent.click(screen.getByText("Reload Zapret status"));
  await waitFor(() => expect(screen.getByRole("combobox")).toBeEnabled());
  expect(fetch).toHaveBeenCalledTimes(3);
});

it("does not certify startup on an incompatible path even when the revision matches", async () => {
  const lost = { ...active, compatible: false };
  const fetch = await open(initial, lost, lost, lost);
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByText("Enable Zapret"));
  fireEvent.click(screen.getByText("Confirm start"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "forwarding rules",
  );
  expect(screen.queryByText("Zapret change verified.")).toBeNull();
  fireEvent.click(screen.getByText("Reload Zapret status"));
  await waitFor(() => expect(screen.getByText("Disable Zapret")).toBeEnabled());
  expect(fetch).toHaveBeenCalledTimes(4);
});
