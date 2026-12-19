import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, it, expect, vi } from "vitest";
import ZapretPanel from "./ZapretPanel";
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
it("requires approval and passes only the observed revision to enable", async () => {
  const fetch = vi.fn<typeof globalThis.fetch>(async (_, init) =>
    Response.json({
      profile: "alt11",
      revision: "rev",
      compatible: true,
      exceptions: [],
      active: !!init?.body,
      enabled: !!init?.body,
      queued: !!init?.body,
      lan: "lan",
      wan: "wan",
      packets: 0,
    }),
  );
  vi.stubGlobal("fetch", fetch);
  render(<ZapretPanel />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Reload Zapret status"));
  const enable = await screen.findByText("Enable Zapret");
  expect(enable).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(enable);
  expect(await screen.findByText("Disable Zapret")).toBeEnabled();
  expect(fetch).toHaveBeenLastCalledWith(
    "/api/zapret/enable",
    expect.objectContaining({ body: JSON.stringify({ revision: "rev" }) }),
  );
});
