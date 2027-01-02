import { expect, type Page, type TestInfo } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { measureTargets } from "./touchAudit";

export async function checkMeasurements(
  { page }: { page: Page },
  info: TestInfo,
) {
  const unit = "debian-router-api.service",
    other = "debian-router-monitor.service";
  const at = "2026-12-01T04:30:25Z",
    marker = "private-message-fixture",
    cursor = "a".repeat(32);
  const event = {
    at,
    unit: other,
    priority: 3,
    category: "timeout",
    message: marker,
  };
  const sample = {
    generated_at: at,
    partial: false,
    context: {
      revision: 7,
      changes: [{ at, before: 6, after: 7 }],
      unavailable: false,
      raw: marker,
    },
  };
  const queries: unknown[] = [],
    operations: string[] = [];
  let targets = 0,
    files = 0,
    reports = 0;
  let release: () => void = () => {};
  const delayed = new Promise<void>((resolve) => {
    release = resolve;
  });
  let releaseFile: () => void = () => {};
  const lateFile = new Promise<void>((resolve) => {
    releaseFile = resolve;
  });
  await page.route("**/api/**", async (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname,
      post = req.method() === "POST";
    const send = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (path === "/api/auth/session")
      return send({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return send({
        transaction: null,
        can_confirm: false,
        server_time: new Date().toISOString(),
      });
    if (path === "/api/diagnostics/journal") {
      if (!post) return ++targets === 1 ? send({}, 403) : send([unit, other]);
      queries.push(req.postDataJSON());
      if (queries.length === 1) return send({ ...sample, events: [] });
      if (queries.length === 2)
        return send({ ...sample, events: Array(11).fill(event) });
      if (queries.length === 4) return send({}, 409);
      return send({
        ...sample,
        partial: true,
        events: Array(10).fill(event),
        next: cursor,
      });
    }
    if (path === "/api/diagnostics/lab") {
      if (!post) return send({ enabled: true });
      const body = req.postDataJSON();
      operations.push(body.operation);
      expect(body.interface).toBe("lo");
      if (body.operation === "iperf") {
        await delayed;
        return send({ bps: 2100000 });
      }
      expect(body.reverse).toBe(false);
      return operations.length === 2 ? send({}, 403) : send({ size: 920 });
    }
    if (path === "/api/diagnostics/pcap" && post) {
      files++;
      if (files === 2) await lateFile;
      return route.fulfill({
        contentType: "application/vnd.tcpdump.pcap",
        body: Buffer.alloc(files === 1 ? 921 : 920),
      });
    }
    if (path === "/api/diagnostics/report" && !post) {
      reports++;
      if (reports === 4) await lateFile;
      if (reports === 1) return send({}, 403);
      if (reports === 2)
        return send({ ...sample, schema_version: 2, events: [] });
      return send({
        ...sample,
        schema_version: 1,
        journal_status: "available",
        events: [event],
        services: [{ unit: other, state: "active", extra: marker }],
      });
    }
    return send({}, 404);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/diagnostics");
  await expect(
    page.getByText("WAN status is unavailable.", { exact: true }),
  ).toBeVisible();
  const choose = async (id: string) => {
    const tab = page.locator('[data-diagnostic-view="' + id + '"]');
    await tab.click();
    await expect(tab).toHaveAttribute("aria-pressed", "true");
  };
  const saved: string[] = [];
  page.on("download", (f) => saved.push(f.suggestedFilename()));
  const download = async (label: string) => {
    const [file] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: label }).click(),
    ]);
    const text = await readFile(await file.path(), "utf8");
    await file.delete();
    expect(text).not.toContain(marker);
    expect(text).not.toContain(cursor);
    return JSON.parse(text);
  };
  await choose("journal");
  const journal = page.locator("[data-service-journal]");
  await journal.getByRole("button", { name: "Retry" }).click();
  const read = journal.locator("[data-journal-read]"),
    list = journal.locator("[data-journal-page]");
  await read.click();
  await expect(list).toContainText("No matching events.");
  for (const [name, value] of Object.entries({
    unit: other,
    limit: "10",
    priority: "3",
    period: "15",
  }))
    await journal.locator('[name="journal-' + name + '"]').selectOption(value);
  await expect(list).toHaveCount(0);
  await read.click();
  await expect(journal).toContainText("Journal unavailable");
  await expect(list).toHaveCount(0);
  await read.click();
  await expect(list.locator("ol li")).toHaveCount(10);
  expect(queries[2]).toEqual({
    unit: other,
    limit: 10,
    priority: 3,
    minutes: 15,
    cursor: "",
  });
  expect((await download("Save this page")).events).toHaveLength(10);
  await journal.getByRole("button", { name: "Older events" }).click();
  await expect(journal).toContainText("Journal changed");
  expect(queries[3]).toMatchObject({ cursor });
  await journal.locator("[data-journal-follow]").click();
  await expect(list).toBeVisible();
  await choose("lab");
  await expect(list).toHaveCount(0);
  const lab = page.locator("[data-lab]");
  await expect(lab.locator("option[value=capture]")).toHaveCount(0);
  await lab.locator("[data-lab-run]").click();
  await expect.poll(() => operations).toEqual(["iperf"]);
  await lab.locator("[data-lab-stop]").click();
  release();
  await expect(lab).toContainText("Measurement canceled");
  await expect(lab.locator("output")).toHaveCount(0);
  await choose("pcap");
  await expect(lab.locator("[name=lab-direction]")).toHaveCount(0);
  const confirmation = lab.locator("input");
  for (let i = 0; i < 2; i++) {
    await confirmation.fill("synthetic-value");
    await lab.locator("[data-lab-run]").click();
    await expect(confirmation).toHaveValue("");
    if (i === 0) await expect(lab).toContainText("Confirmation failed");
  }
  await lab.getByRole("button", { name: /Download PCAP/ }).click();
  await expect(lab).toContainText("Capture expired.");
  expect(files).toBe(1);
  await confirmation.fill("synthetic-value");
  await lab.locator("[data-lab-run]").click();
  await lab.getByRole("button", { name: /Download PCAP/ }).click();
  await expect.poll(() => files).toBe(2);
  await lab.locator("[data-lab-stop]").click();
  await expect(lab).toContainText("Measurement canceled");
  await choose("report");
  const report = page.locator("[data-failure-report]");
  for (const error of ["Sign in as administrator", "could not be downloaded"]) {
    await report
      .getByRole("button", { name: "Download failure report" })
      .click();
    await expect(report.getByRole("alert")).toContainText(error);
  }
  expect((await download("Download failure report")).schema_version).toBe(1);
  await report.getByRole("button", { name: "Download failure report" }).click();
  await expect.poll(() => reports).toBe(4);
  await report.getByRole("button", { name: "Cancel" }).click();
  releaseFile();
  expect(operations).toEqual(["iperf", "capture", "capture", "capture"]);
  await page.waitForTimeout(5100);
  expect(saved).toEqual(["service-events.json", "router-failure-report.json"]);
  expect(queries).toHaveLength(5);
  expect(
    await page.evaluate(() =>
      JSON.stringify([
        history.state,
        location.href,
        localStorage,
        sessionStorage,
      ]),
    ),
  ).not.toContain(marker);
  await choose("journal");
  await journal.locator('[name="journal-unit"]').selectOption(other);
  await journal.locator('[name="journal-limit"]').selectOption("10");
  await read.click();
  await expect(list).toBeVisible();
  await journal.locator("[data-journal-follow]").click();
  await expect(list).toBeVisible();
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", {
      value: true,
      configurable: true,
    });
    document.dispatchEvent(new Event("visibilitychange"));
    Reflect.deleteProperty(document, "hidden");
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(read).toBeEnabled();
  await expect(journal.locator("[data-journal-stop]")).toHaveCount(0);
  await page.locator(".locale-control select").selectOption("ru");
  for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
    await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("journal-ru-" + width + ".png"),
      });
  }
}
