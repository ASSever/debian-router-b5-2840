import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkSQM({ page }: { page: Page }, info: TestInfo) {
  const writes: unknown[] = [];
  let reply = 409,
    revision = "a".repeat(64),
    available = true,
    reads = 0,
    samples = 0,
    stale = false,
    readError = false;
  const endpoint = "/api/network/sqm";
  const queue = {
    mode: "fq_codel",
    up_kbit: 256,
    down_kbit: 2500000,
    overhead: 128,
    clients: [
      {
        mac: "02:00:00:00:00:01",
        up_kbit: 128,
        down_kbit: 2500000,
        priority: "high",
      },
    ],
  };
  const status = (profile?: typeof queue) => ({
    device: "wan0",
    lan: "lan0",
    revision,
    clients_available: available && !profile,
    available: available && !profile,
    cake: true,
    fq_codel: true,
    active: !!profile,
    peak_cpu_percent: 93,
    profile,
  });
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    if (req.method() !== "GET") {
      expect(path).toBe(endpoint);
      expect(req.method()).toBe("PUT");
      const data = req.postDataJSON();
      writes.push(data);
      if (reply === 0) return route.abort("connectionreset");
      if (reply !== 200)
        return route.fulfill({
          status: reply,
          json: { error: "sqm_conflict" },
        });
      revision = data.profile ? "c".repeat(64) : "d".repeat(64);
      return route.fulfill({ json: status(data.profile ?? undefined) });
    }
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
    if (path === endpoint) {
      reads++;
      if (readError) return route.fulfill({ status: 503, json: {} });
      return route.fulfill({ json: status() });
    }
    if (path === "/api/dashboard") {
      samples++;
      return route.fulfill({
        json: {
          stale,
          points: [
            {
              sampled_at: new Date().toISOString(),
              traffic_available: true,
              interfaces: [
                {
                  name: "wan0",
                  rx_bytes_per_second: 0,
                  tx_bytes_per_second: null,
                },
                {
                  name: "lan0",
                  rx_bytes_per_second: 12500,
                  tx_bytes_per_second: 25000,
                },
              ],
            },
          ],
        },
      });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/internet");
  const root = page.locator(".sqm-workspace"),
    button = (name: string) => root.getByRole("button", { name, exact: true });
  const refresh = button("Refresh SQM"),
    enable = button("Enable SQM"),
    disable = button("Disable SQM"),
    sample = button("Read traffic sample");
  const mode = root.getByLabel("Queue discipline"),
    rates = root.locator(".sqm-sample"),
    fields = root.locator('input[type="number"]');
  await expect(root).toContainText("High CPU load");
  expect([reads, samples]).toEqual([1, 0]);
  await sample.click();
  await expect(rates).toContainText("Upload Unavailable");
  await expect(rates).toContainText("Download 0 kbit/s");
  await mode.selectOption("fq_codel");
  await button("Add client limit").click();
  const mac = root.getByLabel("MAC", { exact: true });
  await mac.fill("01:00:00:00:00:01");
  await expect(enable).toBeDisabled();
  await mac.fill("02:00:00:00:00:01");
  await root.getByLabel("Priority").selectOption("high");
  const numbers = ["256", "2500000", "128", "128", "2500000"];
  for (const [index, value] of numbers.entries())
    await fields.nth(index).fill(value);
  for (const [index, bad] of [
    "255",
    "2500001",
    "129",
    "257",
    "127",
  ].entries()) {
    await fields.nth(index).fill(bad);
    await enable.click();
    expect(writes).toHaveLength(0);
    await fields.nth(index).fill(numbers[index]);
  }
  await button("Add client limit").click();
  await mac.last().fill("02:00:00:00:00:01");
  await expect(enable).toBeDisabled();
  await button("Remove limit").last().click();
  await expect(rates).toContainText("lan0");
  await sample.click();
  await expect(rates).toContainText("Upload 100 kbit/s");
  await expect(rates).toContainText("Download 200 kbit/s");
  for (const language of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(language);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await root.evaluate((e) => e.scrollIntoView({ block: "start" }));
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        language === "ru" &&
        info.project.name === "chromium" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("sqm-ru-" + width + ".png"),
        });
    }
  }
  await page.locator(".locale-control select").selectOption("en");
  await expect(fields.first()).toHaveValue("256");
  expect([reads, samples]).toEqual([1, 2]);
  stale = true;
  await sample.click();
  await expect(rates).toContainText("Traffic sample unavailable.");
  await enable.focus();
  await enable.press("Enter");
  await expect(root).toContainText("queue is busy");
  await expect(enable).toBeDisabled();
  expect(writes).toEqual([{ revision, profile: queue }]);
  readError = true;
  await refresh.click();
  await expect(root).toContainText("SQM status unavailable.");
  await expect(fields.first()).toHaveValue("256");
  await expect(enable).toBeDisabled();
  readError = false;
  revision = "b".repeat(64);
  await refresh.click();
  await expect(root).toContainText("The queue changed.");
  await expect(enable).toBeDisabled();
  await expect(root).toContainText("bbbbbbbbbbbb");
  await button("Discard SQM draft").click();
  await expect(fields.first()).toHaveValue("");
  available = false;
  await refresh.click();
  await expect(root).toContainText("another queue");
  await expect(enable).toHaveCount(0);
  await expect(disable).toHaveCount(0);
  available = true;
  await refresh.click();
  await mode.selectOption("fq_codel");
  await button("Add client limit").click();
  await mac.fill("02:00:00:00:00:01");
  await root.getByLabel("Priority").selectOption("high");
  for (const [index, value] of numbers.entries())
    await fields.nth(index).fill(value);
  reply = 0;
  await enable.click();
  await expect(root).toContainText("SQM result unknown.");
  await expect(enable).toBeDisabled();
  expect(writes).toHaveLength(2);
  await refresh.click();
  await expect(enable).toBeEnabled();
  reply = 200;
  await enable.click();
  await expect(root).toContainText("SQM active");
  await expect(root.locator(".sqm-profile")).toContainText(
    queue.clients[0].mac,
  );
  await expect(enable).toHaveCount(0);
  await expect(button("Discard SQM draft")).toHaveCount(0);
  await disable.click();
  await expect(root).toContainText("The router confirmed SQM is off.");
  await expect(mode).toHaveValue("");
  expect(writes.slice(1)).toEqual([
    { revision: "b".repeat(64), profile: queue },
    { revision: "b".repeat(64), profile: queue },
    { revision: "c".repeat(64), profile: null },
  ]);
  expect([reads, samples]).toEqual([6, 3]);
}
