import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { SystemPanel } from "./AdministrationPanels";
import { isEstimate } from "./backupArchive";

const estimate = {
  report: {
    version: 5,
    bytes: 4210,
    integrity: true,
    decrypted: false,
    included: ["lan"],
    excluded: ["sessions"],
    missing: ["tls"],
    secrets: "references",
  },
  encrypted_bytes: 8600,
  free: 400000,
  schedule_revision: "initial",
  encryption_required: false,
};
it("accepts existing schedule revisions and rejects missing ones", () => {
  for (const revision of ["initial", "A".repeat(26), "1a9f".repeat(8)]) {
    expect(
      isEstimate({ ...estimate, schedule_revision: revision, free: null }),
    ).toBe(true);
  }
  for (const revision of ["", null, undefined, 32, {}]) {
    expect(isEstimate({ ...estimate, schedule_revision: revision })).toBe(
      false,
    );
  }
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("explains how to retry a refused unencrypted backup", async () => {
  const request = vi.fn(async (url: string) => {
    if (url === "/api/backup/estimate") return Response.json(estimate);
    if (url === "/api/auth/archive-permit")
      return new Response(null, { status: 204 });
    if (url === "/api/backup")
      return Response.json(
        { error: "encrypted_backup_required" },
        { status: 422 },
      );
    return new Response(null, { status: 503 });
  });
  vi.stubGlobal("fetch", request);
  render(<SystemPanel onRestored={vi.fn()} />);
  await screen.findByText("Estimated contents for both backup methods");
  const legacy = screen.getByLabelText("Legacy ZIP without encryption");
  fireEvent.click(legacy);
  fireEvent.input(
    document.querySelector("[data-download] input[type=password]")!,
    { target: { value: "local-fixture" } },
  );
  fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
  expect(
    await screen.findByText(/These settings require encryption/),
  ).toBeVisible();
  expect(
    request.mock.calls.filter(([url]) => url === "/api/backup"),
  ).toHaveLength(1);
  expect(legacy).not.toBeChecked();
  expect(screen.getByLabelText("New backup passphrase")).toHaveValue("");
});

it("keeps creation, recipient proof and restore separate and retries a failed estimate", async () => {
  let retry = false;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (url === "/api/backup/estimate")
        return retry
          ? Response.json(estimate)
          : new Response(null, { status: 503 });
      if (url === "/api/backup/schedule")
        return Response.json({
          config: {
            enabled: false,
            revision: "initial",
            recipient: "",
            hours: 1,
            keep: 2,
            mib: 1,
          },
          count: 1,
          history_unavailable: false,
          protection_error: false,
          truncated: false,
          bytes: 5100,
          latest: 1720000000,
          restored: 0,
          failed: true,
          history: {
            manual: {},
            scheduled: {
              success: { at: 1720000000, report: estimate.report },
              failure: { at: 1720000020, problem: "rotation" },
            },
          },
          items: [
            {
              name: "copy.age",
              bytes: 5100,
              at: 1720000000,
              report: estimate.report,
            },
          ],
        });
      return new Response(null, { status: 500 });
    }),
  );
  render(<SystemPanel onRestored={vi.fn()} />);
  await screen.findByText("Backup estimate unavailable.");
  expect(
    screen.getByRole("button", { name: "Download backup" }),
  ).toBeDisabled();
  expect(
    await screen.findByText(/Last completed restore · No record/),
  ).toBeVisible();
  expect(screen.getByText(/Rotation failed/)).toBeVisible();
  expect(screen.queryByText(/Decryption verified/)).toBeNull();
  fireEvent.click(screen.getByText(/Write verified/));
  expect(
    screen
      .getAllByText(/Decryption not confirmed/)
      .some((node) => node.closest("details")?.open),
  ).toBe(true);
  retry = true;
  fireEvent.click(screen.getByText("Refresh estimate"));
  await screen.findByText("Estimated contents for both backup methods");
  expect(screen.getByRole("button", { name: "Download backup" })).toBeEnabled();
});

it("rejects a mismatched download before offering a file", async () => {
  vi.stubGlobal("crypto", {
    subtle: { digest: vi.fn(async () => new Uint8Array(32).buffer) },
  });
  const create = vi.fn();
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (url === "/api/backup/estimate") return Response.json(estimate);
      if (url === "/api/auth/archive-permit")
        return new Response(null, { status: 204 });
      if (url === "/api/backup")
        return new Response("broken", {
          headers: {
            "X-Backup-SHA256": "bad",
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="router-backup.zip"',
          },
        });
      return new Response(null, { status: 503 });
    }),
  );
  Object.defineProperty(URL, "createObjectURL", {
    value: create,
    configurable: true,
  });
  try {
    render(<SystemPanel onRestored={vi.fn()} />);
    await screen.findByText("Estimated contents for both backup methods");
    fireEvent.click(screen.getByLabelText("Legacy ZIP without encryption"));
    fireEvent.input(
      document.querySelector("[data-download] input[type=password]")!,
      { target: { value: "local-fixture" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    expect(
      await screen.findByText("File check failed. Download cancelled."),
    ).toBeVisible();
    expect(create).not.toHaveBeenCalled();
  } finally {
    Reflect.deleteProperty(URL, "createObjectURL");
  }
});
