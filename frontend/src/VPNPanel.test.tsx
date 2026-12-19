import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, it, expect, vi } from "vitest";
import VPNPanel from "./VPNPanel";
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
it("renders stale status without offering a secret or a change", async () => {
  const fetch = vi.fn(async () =>
    Response.json({
      server: {
        revision: "test",
        stale: true,
        peers: [{ name: "trial", zone: "lan", exportable: true }],
      },
      client: {},
    }),
  );
  vi.stubGlobal("fetch", fetch);
  render(<VPNPanel />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Reload VPN status"));
  expect(await screen.findByText("Export peer")).toBeDisabled();
  expect(screen.getByText("Revoke peer")).toBeDisabled();
  expect(screen.getByRole("alert")).toBeVisible();
  expect(screen.queryByLabelText("Confirm administrator password")).toBeNull();
});
