import { expect, type Page, type TestInfo } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { measureTargets } from "./touchAudit";

export async function backupCheck({ page }: { page: Page }, info: TestInfo) {
  const report = {
    version: 5,
    bytes: 6100,
    integrity: true,
    decrypted: false,
    included: ["lan"],
    excluded: ["sessions"],
    missing: ["tls"],
    secrets: "references",
  };
  const config = {
    enabled: false,
    hours: 24,
    keep: 7,
    mib: 128,
    recipient: "",
    revision: "c01d".repeat(8),
  };
  const schedule = {
    config,
    count: 0,
    bytes: 0,
    latest: 0,
    restored: 0,
    failed: false,
    history_unavailable: false,
    protection_error: false,
    truncated: false,
    history: { manual: {}, scheduled: {} },
    items: null,
  };
  const copy = Buffer.from("synthetic archive");
  const hash = createHash("sha256").update(copy).digest("hex");
  const preview = {
    version: 5,
    created: "2026-12-26T00:00:00Z",
    plan: "P".repeat(26),
    report: { ...report, decrypted: true },
    bytes: 6100,
    schema: 2,
    entries: 15,
    differences: ["devices", "monitor", "network"].map((component) => ({
      component,
      changes: 1,
      available: component !== "monitor",
    })),
  };
  let problem = "offline",
    downloads = 0,
    estimates = 0;
  const sends: string[] = [];
  page.on("download", () => downloads++);
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      path = new URL(r.url()).pathname;
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (r.method() !== "GET") sends.push(path);
    switch (path) {
      case "/api/auth/session":
        return reply({ authenticated: true, must_change_password: false });
      case "/api/backup/estimate":
        estimates++;
        if (problem === "offline") return reply({}, 503);
        if (problem === "busy") return reply({}, 409);
        return reply({
          report,
          encrypted_bytes: 8600,
          free: problem === "space" ? 1024 : 1800000,
          encryption_required: true,
          schedule_revision:
            problem === "stale" ? "A".repeat(26) : config.revision,
        });
      case "/api/backup/schedule":
        if (r.method() === "GET") return reply(schedule);
        expect(r.method()).toBe("PUT");
        expect(r.postDataJSON().config.keep).toBe(6);
        expect(r.postDataJSON().config.revision).toBe(config.revision);
        return reply({
          ...schedule,
          config: { ...config, revision: "B".repeat(26) },
        });
      case "/api/auth/archive-permit":
        expect(r.postDataJSON().password).toBe("local-fixture");
        return problem === "permit"
          ? reply({})
          : route.fulfill({ status: 204 });
      case "/api/backup/encrypted":
        return route.fulfill({
          body: copy,
          contentType: "application/octet-stream",
          headers: {
            "Content-Disposition":
              'attachment; filename="router-backup.zip.age"',
            "X-Backup-SHA256": problem === "bad-hash" ? "0".repeat(64) : hash,
          },
        });
      case "/api/backup/preview":
        if (problem === "invalid")
          return reply({
            ...preview,
            differences: [
              preview.differences[0],
              preview.differences[0],
              preview.differences[2],
            ],
          });
        if (problem === "wrong") return reply({}, 400);
        return reply(preview);
      case "/api/backup/restore":
        expect(r.headers()["x-restore-plan"]).toBe(preview.plan);
        expect(r.headers()["x-restore-components"]).toBe(
          problem === "pending" ? "network" : "devices",
        );
        expect(r.headers()["x-restore-confirm"]).toBe("apply");
        if (problem === "pending")
          return reply({ network: true, finalization_pending: true }, 202);
        if (problem === "lost") return route.abort();
        if (problem === "mismatch") return reply({ network: true });
        return reply({}, 409);
      default:
        return reply({}, 503);
    }
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/system");
  const locale = page.locator(".locale-control select");
  await locale.selectOption("en");
  const panel = page.locator("#backup-workspace");
  const estimate = panel.locator("[data-estimate]"),
    manual = panel.locator("[data-download]"),
    policy = panel.locator("[data-schedule]");
  const refresh = estimate.getByRole("button"),
    zip = manual.locator("[type=checkbox]"),
    download = manual.getByRole("button", { name: "Download backup" });
  await expect(estimate.getByRole("alert")).toContainText("unavailable");
  await expect(download).toBeDisabled();
  problem = "busy";
  await refresh.click();
  await expect(estimate.getByRole("alert")).toContainText("Configuration busy");
  problem = "stale";
  await refresh.click();
  await expect(policy.getByRole("alert")).toContainText("Schedule changed.");
  await expect(policy.locator("[type=submit]")).toBeDisabled();
  expect(sends).toEqual([]);
  problem = "space";
  await refresh.click();
  await expect(estimate).toContainText("Encryption required.");
  await expect(zip).toBeDisabled();
  await policy.locator("[name=enabled]").check();
  await expect(policy.getByRole("alert")).toContainText("exceeds");
  await expect(policy.locator("[type=submit]")).toBeDisabled();
  expect(sends).toEqual([]);
  await policy.locator("[name=enabled]").uncheck();
  await policy.locator("[name=password]").fill("local-fixture");
  await policy.locator("[name=confirm]").check();
  await policy.locator("[name=keep]").fill("6");
  await expect(policy.locator("[name=password]")).toHaveValue("");
  await expect(policy.locator("[name=confirm]")).not.toBeChecked();
  const reload = policy.getByRole("button", { name: "Refresh schedule" });
  await reload.click();
  const guard = page.getByRole("dialog", { name: "Unsaved changes" });
  await guard.getByText("Stay on this page").click();
  await expect(policy.locator("[name=keep]")).toHaveValue("6");
  problem = "mismatch";
  await policy.locator("[name=password]").fill("local-fixture");
  await policy.locator("[name=confirm]").check();
  await policy.locator("[type=submit]").click();
  await expect(policy).toContainText("Schedule not confirmed.");
  await expect(policy.locator("[type=submit]")).toBeDisabled();
  await reload.click();
  await guard.getByText("Discard changes and continue").click();
  await expect(policy.locator("[name=keep]")).toHaveValue("7");
  const send = async () => {
    await manual
      .locator("[autocomplete=new-password]")
      .fill("disposable-test-phrase");
    await manual
      .locator("[autocomplete=current-password]")
      .fill("local-fixture");
    await download.click();
  };
  problem = "permit";
  await send();
  await expect(manual.getByRole("alert")).toContainText("Operation denied");
  expect(sends).toEqual(["/api/backup/schedule", "/api/auth/archive-permit"]);
  problem = "bad-hash";
  await send();
  await expect(manual.getByRole("alert")).toContainText("File check failed");
  expect(downloads).toBe(0);
  problem = "";
  const event = page.waitForEvent("download");
  await send();
  const file = await event;
  expect(file.suggestedFilename()).toBe("router-backup.zip.age");
  expect(await readFile(await file.path())).toEqual(copy);
  await file.delete();
  await expect(manual.locator("[data-checksum]")).toContainText(hash);
  await expect(manual.locator("[autocomplete=current-password]")).toHaveValue(
    "",
  );
  await expect(manual.locator("[autocomplete=new-password]")).toHaveValue("");
  const opener = panel.locator("[data-recovery] button").first();
  await opener.press("Enter");
  const dialog = page.locator("dialog.archive-dialog[open]"),
    view = dialog.locator("[data-restore-preview]");
  const selectFile = () =>
    dialog.locator("[name=archive]").setInputFiles({
      name: "copy.zip.age",
      mimeType: "application/octet-stream",
      buffer: copy,
    });
  await selectFile();
  const password = dialog.locator("[name=password]"),
    key = dialog.locator("[name=key]"),
    confirm = dialog.locator("[name=confirm]"),
    submit = dialog.locator("[type=submit]");
  const fill = async () => {
    await key.fill("disposable-test-phrase");
    await password.fill("local-fixture");
  };
  const inspect = async () => {
    await fill();
    await submit.click();
  };
  for (const [fault, error] of [
    ["invalid", "Could not verify"],
    ["wrong", "decryption key"],
  ]) {
    problem = fault;
    await inspect();
    await expect(dialog.getByRole("alert")).toContainText(error);
    await expect(view).toHaveCount(0);
  }
  problem = "";
  await inspect();
  await expect(view).toBeFocused();
  await expect(dialog.locator("[name=monitor]")).toBeDisabled();
  await dialog.locator("[name=devices]").check();
  await confirm.check();
  await fill();
  await dialog.locator("[name=network]").check();
  await expect(confirm).not.toBeChecked();
  await expect(password).toHaveValue("");
  await expect(key).toHaveValue("");
  await expect(submit).toBeDisabled();
  await expect(dialog.getByRole("alert")).toContainText(preview.plan);
  await selectFile();
  await expect(view).toHaveCount(0);
  await inspect();
  await dialog.locator("[name=devices]").check();
  await page.keyboard.press("Escape");
  await expect(opener).toBeFocused();
  const initialReads = estimates;
  for (const lang of ["ru", "en"]) {
    await locale.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await refresh.focus();
      await panel.evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("backup-" + width + ".png"),
        });
      await opener.click();
      await expect(dialog).toBeVisible();
      await expect(dialog.locator("[name=archive]")).toHaveValue("");
      await expect
        .poll(() => dialog.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeLessThanOrEqual(1);
      await page.keyboard.press("Escape");
      await expect(opener).toBeFocused();
    }
  }
  expect(estimates).toBe(initialReads);
  await opener.click();
  await selectFile();
  for (const [fault, error] of [
    ["conflict", "Preview expired"],
    ["lost", "result is unknown"],
    ["mismatch", "result is unknown"],
  ]) {
    problem = fault;
    await inspect();
    await dialog.locator("[name=devices]").check();
    await confirm.check();
    await fill();
    await submit.click();
    await expect(dialog.getByRole("alert")).toContainText(error);
    await expect(view).toHaveCount(0);
    await expect(confirm).toHaveCount(0);
    await expect(password).toHaveValue("");
    await expect(key).toHaveValue("");
  }
  expect(sends.filter((s) => s === "/api/backup/restore")).toHaveLength(3);
  expect(sends.filter((s) => s === "/api/backup/encrypted")).toHaveLength(2);
  expect(sends.filter((s) => s === "/api/backup/schedule")).toHaveLength(1);
  expect(sends).not.toContain("/api/backup");
  expect(downloads).toBe(1);
  problem = "pending";
  await inspect();
  await dialog.locator("[name=network]").check();
  await confirm.check();
  await fill();
  await submit.click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByText(
      /finish recovery when the API restarts.*locally supervised reboot/,
    ),
  ).toBeVisible();
  expect(sends.filter((s) => s === "/api/backup/restore")).toHaveLength(4);
}
