import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { SystemPanel } from "./AdministrationPanels";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("explains how to retry a refused unencrypted backup", async () => {
  const request = vi.fn(async (url: string) => {
    if (url === "/api/auth/archive-permit") return Response.json({});
    if (url === "/api/backup")
      return Response.json(
        { error: "encrypted_backup_required" },
        { status: 422 },
      );
    return new Response(null, { status: 503 });
  });
  vi.stubGlobal("fetch", request);
  render(<SystemPanel onRestored={vi.fn()} />);
  const legacy = screen.getByLabelText("Legacy ZIP without encryption");
  fireEvent.click(legacy);
  fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
  expect(
    await screen.findByText(/These settings require encryption/),
  ).toBeVisible();
  expect(
    request.mock.calls.filter(([url]) => url === "/api/backup"),
  ).toHaveLength(1);
  fireEvent.click(legacy);
  expect(screen.getByLabelText("New backup passphrase")).toHaveValue("");
});
