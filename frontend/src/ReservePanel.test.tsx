import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ReservePanel from "./ReservePanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const view = {
  revision: "test.2",
  group: "group",
  sources: ["client"],
  order: [11, 12],
  live: [11, 12],
  now_ms: 6000,
  settings: { first: 11, down: 2, up: 3, pause: 10, return: "prefer" },
  decision: { status: "confirmed", fresh_until_ms: 18000 },
  probed_ms: 5000,
  applied: 11,
  manual: 0,
  pause_until_ms: 0,
  history: [
    { seq: 2, at_ms: 5900, from: "block", to: "s11", reason: "confirmed" },
  ],
  outcomes: { 11: ["ok", "ok", "no_reply", "ok"] },
};
function open() {
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  const { container } = render(<ReservePanel />);
  expect(f).not.toHaveBeenCalled();
  return { f, container };
}
it("keeps live choice separate from the historical event and refuses a deleted server", async () => {
  const { f, container } = open();
  f.mockResolvedValueOnce(
    Response.json({
      ...view,
      live: [12],
      applied: 0,
      probed_ms: 0,
      outcomes: null,
    }),
  );
  fireEvent.click(screen.getByText("Read the isolated group"));
  await screen.findByText("Server removed or stopped");
  expect(container.querySelector("[data-current]")).toHaveAttribute(
    "data-current",
    "0",
  );
  expect(container.querySelector("select[name=pin]")).toHaveValue("12");
  expect(container.querySelectorAll("select[name=pin] option")).toHaveLength(1);
  expect(container.querySelector("[data-preview]")).toBeDisabled();
  expect(container.querySelector("[data-pin]")).toBeDisabled();
});
it("requires a fresh preview and consent, then reports a competing revision", async () => {
  const { f, container } = open();
  f.mockResolvedValueOnce(Response.json(view))
    .mockResolvedValueOnce(
      Response.json({
        ...view,
        preview: view.history,
        receipt: "abc",
        expires: 66000,
      }),
    )
    .mockResolvedValueOnce(Response.json({}, { status: 409 }));
  fireEvent.click(screen.getByText("Read the isolated group"));
  await screen.findByText(/UDP4 · No reply/);
  fireEvent.change(container.querySelector("input[name=down]")!, {
    target: { value: "0" },
  });
  expect(container.querySelector("[data-preview]")).toBeDisabled();
  fireEvent.change(container.querySelector("input[name=down]")!, {
    target: { value: "3" },
  });
  fireEvent.click(screen.getByText("Preview failure"));
  const save = await screen.findByText("Save session policy");
  expect(save).toBeDisabled();
  fireEvent.click(screen.getByText("Apply to all listed sources"));
  fireEvent.click(save);
  const alert = await screen.findByRole("alert");
  await waitFor(() => expect(alert).toHaveFocus());
  expect(container.querySelector("[data-current]")).toBeNull();
  expect(JSON.parse(f.mock.calls[2][1].body)).toMatchObject({
    action: "save",
    settings: { down: 3 },
    confirm: true,
    receipt: "abc",
  });
});
it("offers retry after an outage, checks expiration and aborts observation", async () => {
  const { f, container } = open();
  f.mockResolvedValueOnce(
    Response.json({}, { status: 503 }),
  ).mockResolvedValueOnce(Response.json({ ...view, now_ms: 30000 }));
  fireEvent.click(screen.getByText("Read the isolated group"));
  fireEvent.click(await screen.findByText("Read group again"));
  await screen.findByText("Stop watching");
  expect(container.querySelector("[data-current]")).toHaveAttribute(
    "data-current",
    "0",
  );
  expect(container.querySelector("[data-result]")).toBeNull();
  fireEvent.click(screen.getByText("Stop watching"));
  expect(container.querySelector("[data-current]")).toBeNull();
});

it("clears manual consent if a worker exits within the same revision", async () => {
  const { f, container } = open();
  f.mockResolvedValueOnce(Response.json(view)).mockResolvedValueOnce(
    Response.json({ ...view, live: [12], applied: 0 }),
  );
  fireEvent.click(screen.getByText("Read the isolated group"));
  await screen.findByText("Confirm temporary selection");
  fireEvent.click(screen.getByText("Confirm temporary selection"));
  expect(container.querySelector("[data-pin]")).toBeEnabled();
  fireEvent(document, new Event("visibilitychange"));
  await screen.findByText("Server removed or stopped");
  expect(container.querySelector("[data-pin-confirm]")).not.toBeChecked();
  expect(container.querySelector("select[name=pin]")).toHaveValue("12");
  fireEvent.click(screen.getByText("Confirm temporary selection"));
  expect(container.querySelector("[data-pin]")).toBeEnabled();
});
