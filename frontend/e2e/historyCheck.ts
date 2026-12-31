import { expect, type Page, type TestInfo } from "@playwright/test";
import { sample } from "./topologyCheck";
import { measureTargets } from "./touchAudit";

export async function checkHistory({ page }: { page: Page }, info: TestInfo) {
  let shift = true,
    readCount = 0,
    writes = 0,
    fail = false;
  await page.clock.install();
  const snapshot = sample("normal");
  const targets = [
    { name: "edge", kind: "tcp", path: "wan", address: "example.org:443" },
  ];
  const report = {
    config: {
      targets,
      interval_seconds: 60,
      timeout_seconds: 5,
      dns_server: "",
    },
    revision: "a".repeat(64),
    editable: true,
    stale: false,
    events: [],
    quality: {},
    history: [],
  };
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      url = new URL(req.url());
    if (req.method() !== "GET") {
      writes++;
      if (req.method() !== "PUT" || url.pathname !== "/api/monitor")
        return route.abort();
      report.config = req.postDataJSON().config;
      report.revision = String(writes).repeat(64);
      return fail ? route.abort() : route.fulfill({ json: report.config });
    }
    const now = new Date().toISOString();
    switch (url.pathname) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/config/operation":
        return route.fulfill({ json: { stage: "idle", server_time: now } });
      case "/api/network/transaction":
        return route.fulfill({
          json: { transaction: null, server_time: now, can_confirm: false },
        });
      case "/api/monitor":
        readCount++;
        return route.fulfill({ json: report });
      case "/api/dashboard":
        return route.fulfill({ json: snapshot });
      case "/api/dashboard/history": {
        const [from, to, step] = ["from", "to", "step"].map((k) =>
          Number(url.searchParams.get(k)),
        );
        const buckets = Array.from({ length: (to - from) / step }, (_, i) => ({
          start: from + (i + Number(shift)) * step,
          observed_ms: i === 1 ? 0 : step * 1000,
          unknown: i === 1,
          reset: i === 2,
          truncated: false,
          download_bytes: i < 3 ? 0 : (1 + ((i * 11) % 23)) * step * 125000,
          upload_bytes: i < 3 ? 0 : (1 + ((i * 7) % 13)) * step * 25000,
        }));
        return route.fulfill({
          json: { step, buckets, totals: [], truncated: false },
        });
      }
      default:
        return route.fulfill({ status: 404, json: {} });
    }
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/monitoring");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const region = page.locator(".traffic-window");
  await expect(region).toContainText("History unavailable");
  await expect(region.locator(".traffic-graph")).toHaveCount(0);
  shift = false;
  await region.locator("select").selectOption("1");
  await expect(region.locator(".traffic-graph > div")).toHaveCount(288);
  for (const [period, count, step] of [
    [2, 336, 1800],
    [3, 360, 21600],
    [4, 365, 86400],
    [0, 120, 30],
  ]) {
    await region.locator("select").selectOption(String(period));
    await expect(region.locator(".traffic-graph > div")).toHaveCount(count);
    const end = (Math.floor(Date.parse(snapshot.at) / 1000 / step) + 1) * step;
    const boundaries = region.locator(".history-bounds time");
    for (const [i, seconds] of [end - count * step, end].entries()) {
      await expect(boundaries.nth(i)).toHaveAttribute(
        "datetime",
        new Date(seconds * 1000).toISOString(),
      );
    }
  }
  await expect(region.locator("[data-gap]")).toHaveCount(2);
  await region.locator("summary").click();
  const values = region.locator(".chart-values tbody tr");
  await expect(values).toHaveCount(120);
  await expect(values.first().locator("td")).toHaveText(["0 bit/s", "0 bit/s"]);
  for (const i of [1, 2])
    await expect(values.nth(i).locator("td")).toHaveText([
      "Unavailable",
      "Unavailable",
    ]);
  await region.locator("input").press("Home");
  await expect(region.locator(".dashboard-legend")).toContainText(
    "Download 0 bit/s",
  );
  await region.locator("input").press("ArrowRight");
  await expect(region.locator(".dashboard-legend")).toContainText(
    "Download Unavailable",
  );
  await region.locator("input").press("End");
  await region.locator("summary").click();
  await page.locator(".locale-control select").selectOption("ru");
  await page.locator("main h1").click();
  await page.mouse.move(0, 0);
  for (const [width, height] of [
    [1440, 900],
    [1024, 768],
    [768, 900],
    [320, 760],
    [360, 780],
    [844, 390],
    [390, 844],
  ]) {
    await page.setViewportSize({ width, height });
    await page.locator("main").evaluate((el) => {
      el.scrollTop = 0;
    });
    await expect
      .poll(() => page.evaluate(measureTargets), { message: String(width) })
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("monitoring-ru-" + width + ".png"),
      });
  }
  await page.locator(".locale-control select").selectOption("en");
  for (const [i, id] of [
    "traffic-heading",
    "probe-events",
    "monitor-resources",
    "probe-targets",
  ].entries()) {
    await page.locator(".monitor-jumps button").nth([0, 2, 3, 1][i]).click();
    await expect(page.locator("#" + id)).toBeFocused();
  }
  const panel = page.locator(".probe-panel");
  const save = panel.getByRole("button", { name: "Apply settings" });
  for (const name of ["saved", "unknown"]) {
    fail = name === "unknown";
    await panel.getByRole("button", { name: "Edit targets" }).click();
    await expect(save).toBeDisabled();
    await panel.getByLabel("Target name").fill(name);
    await save.click();
    await expect(panel.locator("article strong")).toHaveText(name);
    if (fail) {
      await expect(panel.getByRole("alert")).toContainText(
        "Save not confirmed",
      );
      await expect(save).toBeDisabled();
      await panel.getByRole("button", { name: "Cancel" }).click();
    } else
      await expect(panel.getByRole("status")).toContainText(
        "Monitor settings saved",
      );
  }
  expect(writes).toBe(2);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.locator('#page-navigation a[href="/devices"]').click();
  await expect(panel).toHaveCount(0);
  const before = readCount;

  await page.clock.fastForward(31000);
  expect(readCount).toBe(before);
}
