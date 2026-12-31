import { expect, type Page, type TestInfo } from "@playwright/test";
import { sample } from "./topologyCheck";
import { measureTargets } from "./touchAudit";

function readings(scenario: string) {
  const data = sample(scenario);
  const current = data.points[0];
  const port = current.interfaces[0];
  const points = [
    3,
    8,
    7,
    10,
    5,
    4,
    0,
    null,
    8,
    17,
    13,
    9,
    16,
    19,
    12,
    15,
    12,
    21,
    16,
    14,
    18,
    17,
    23,
    19,
    12,
    14,
    11,
    15,
    17,
    13,
  ];
  const chart = points.map((rx, i) => ({
    sampled_at: new Date(
      Date.parse(data.at) - (points.length - i) * 30000,
    ).toISOString(),
    clients: [],
    interfaces: [
      {
        ...port,
        rx_bytes_per_second: rx === null ? null : rx * 1024,
        tx_bytes_per_second: (((i * 3) % 7) + 2) * 512,
      },
    ],
  }));
  const partial = scenario === "missing";
  const stale = scenario === "stale";
  if (partial || stale) {
    for (const name of ["metrics", "clients", "services"] as const) {
      const src = data.sources[name];
      src.fresh = false;
      src.state = partial ? "unavailable" : "stale";
      if (partial) src.at = "";
    }
  }
  return {
    ...data,
    chart,
    stale,
    points: partial
      ? []
      : [
          {
            ...current,
            system: {
              ...current.system,
              cpu_percent: stale ? 0 : 24,
              temperature_c: 42.5,
              memory: { used_bytes: 3 * 2 ** 30, total_bytes: 8 * 2 ** 30 },
            },
          },
        ],
  };
}

export async function checkMonitor({ page }: { page: Page }, info: TestInfo) {
  let scenario = "normal",
    reads = 0,
    writes = 0;
  await page.route("**/api/**", (route) => {
    const request = route.request();
    if (request.method() !== "GET") {
      writes++;
      return route.abort();
    }
    const path = new URL(request.url()).pathname;
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/network/transaction")
      return route.fulfill({
        json: {
          transaction: null,
          server_time: new Date().toISOString(),
          can_confirm: false,
        },
      });
    if (path === "/api/config/operation")
      return route.fulfill({
        json: { stage: "idle", server_time: new Date().toISOString() },
      });
    if (path === "/api/dashboard/overview") {
      reads++;
      if (scenario === "lost") return route.fulfill({ status: 503, json: {} });
      return route.fulfill({ json: readings(scenario) });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await expect(page.locator(".topology-path")).toBeVisible();
  await page.getByLabel("Panel layout").selectOption("workstation");
  const monitor = page.locator(".system-monitor");
  const cpu = monitor.locator('[data-metric="cpu"]');
  const ports = monitor.locator(".monitor-ports");
  const wan = ports.getByRole("button", { name: "eth0" });
  const chart = monitor.locator(".dashboard-chart");
  await expect(cpu).toContainText("24 %");
  await expect(monitor.locator('[data-metric="ram"]')).toContainText("37.5 %");
  await expect(monitor.locator('[data-metric="wan"]')).toContainText(
    "8,192 B/s",
  );
  await expect(monitor.locator('[data-metric="clients"]')).toContainText("2");
  await expect(ports.locator("tbody tr")).toHaveCount(3);
  await expect(chart.locator("[data-run=rx]")).toHaveCount(2);
  await expect(chart.locator("[data-rate=zero]")).toHaveCount(1);
  await chart.locator("summary").click();
  const rows = chart.locator("tbody tr");
  await expect(rows).toHaveCount(31);
  await expect(rows.nth(6).locator("td").first()).toHaveText("0 B/s");
  await expect(rows.nth(7).locator("td").first()).toHaveText("Unavailable");
  await chart.locator("summary").click();
  await wan.click();
  const side = page.locator(".work-inspector .source-inspector");
  await expect(side.locator("h2")).toBeFocused();
  await expect(side).toContainText("Kernel link");
  await expect(side).toContainText("8,192 B/s");
  await page.keyboard.press("Escape");
  await expect(wan).toBeFocused();
  await page.locator(".locale-control select").selectOption("ru");
  await page.locator("main h1").click();
  await page.mouse.move(0, 0);
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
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
    await expect
      .poll(() => page.evaluate(measureTargets), { message: String(width) })
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    expect(
      await chart
        .locator(".dashboard-plot")
        .evaluate((el) =>
          Math.abs(
            el.querySelector("svg")!.getBoundingClientRect().width -
              el.clientWidth,
          ),
        ),
      String(width),
    ).toBeLessThan(2);
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("monitor-ru-" + width + ".png"),
      });
  }
  await wan.click();
  const modal = page.locator("dialog[open] .source-inspector");
  await expect(modal.locator("h2")).toBeFocused();
  await page.goBack();
  await expect(wan).toBeFocused();
  expect(reads).toBe(1);
  await page.locator(".locale-control select").selectOption("en");
  const mark = page.locator(".topology-access button");
  await mark.click();
  await expect(mark).toHaveAttribute("aria-pressed", "true");
  await page.evaluate(() =>
    document.dispatchEvent(new Event("visibilitychange")),
  );
  await expect(mark).toHaveAttribute("aria-pressed", "false");
  for (scenario of ["dns", "cable", "missing", "stale"]) {
    await page.reload();
    await expect(monitor).toBeVisible();
    if (scenario === "dns") {
      await expect(page.locator(".topology-notice")).toContainText(
        "name resolution failed",
      );
      await expect(page.locator(".topology-notice a")).toHaveAttribute(
        "href",
        "/monitoring",
      );
    } else if (scenario === "cable") {
      await expect(ports.locator("tbody tr").first()).toContainText("No link");
      await expect(monitor.locator('[data-metric="wan"] strong')).toHaveText(
        "—",
      );
    } else if (scenario === "missing") {
      await expect(cpu.locator("strong")).toHaveText("—");
      await expect(ports.locator("tbody tr").first()).toContainText(
        "Link detected",
      );
      await expect(chart).toHaveCount(0);
    } else {
      await expect(monitor.locator(".monitor-tools")).toContainText(
        "Stale measurement",
      );
      await expect(monitor.locator(".monitor-metrics progress")).toHaveCount(0);
      await expect(cpu).toContainText("0 %");
    }
  }
  await page.clock.install();
  scenario = "normal";
  await page.reload();
  await expect(cpu).toContainText("24 %");
  scenario = "lost";
  await page.clock.fastForward(30_000);
  await expect(monitor.locator(".monitor-tools")).toContainText(
    "Stale measurement",
  );
  await expect(monitor.locator("[data-node=services]")).toHaveAttribute(
    "data-state",
    "stale",
  );
  await expect(monitor.locator("[data-node=wan_link]")).toHaveAttribute(
    "data-state",
    "stale",
  );
  await expect(monitor.locator(".monitor-metrics progress")).toHaveCount(0);
  scenario = "normal";
  await page.clock.fastForward(30_000);
  await expect(monitor.locator("[data-node=services]")).toHaveAttribute(
    "data-state",
    "ok",
  );
  await page.goto("/?ui=classic");
  await expect(page.locator(".topology-path")).toBeVisible();
  await expect(monitor).toHaveCount(0);
  expect(writes).toBe(0);
}
