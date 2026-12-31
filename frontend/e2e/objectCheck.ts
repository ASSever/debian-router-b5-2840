import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkObjects({ page }: { page: Page }, info: TestInfo) {
  let reads = 0;
  const writes: string[] = [];
  const ipv6 = "fe80:aaaa:bbbb:cccc:dddd:eeee:ffff:1234";
  const name = ipv6 + "%test-uplink";
  const link = {
    address: ipv6,
    zone: "test-uplink",
    state: "REACHABLE",
    ifindex: 8,
    mac: "02:00:00:00:00:12",
  };
  const local = {
    address: "192.0.2.1",
    ifindex: 8,
    state: "STALE",
    mac: "02:00:00:00:00:11",
  };
  const extra = ["DELAY", "REACHABLE", "STALE", "PROBE"].map(
    (state, index) => ({
      ...local,
      address: "192.0.2." + (index + 2),
      mac: "02:00:00:00:00:2" + index,
      state,
    }),
  );
  const snapshots = [
    [local, link, ...extra],
    [{ ...link, state: "PROBE" }, local, ...extra],
    [local, { ...link, mac: "02:00:00:00:00:13" }],
    [],
    [local, link],
  ];
  await page.route("**/api/**", (route) => {
    const req = route.request();
    if (req.method() !== "GET") writes.push(req.method());
    switch (new URL(req.url()).pathname) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/lan/leases":
        return route.fulfill({
          json: {
            observed_at: new Date().toISOString(),
            source_updated_at: new Date().toISOString(),
            entries: [],
            skipped_rows: 0,
          },
        });
      case "/api/network/lan/neighbors":
        return route.fulfill({
          json: {
            interface: "test-uplink",
            observed_at: new Date().toISOString(),
            truncated: false,
            entries: snapshots[reads++],
          },
        });
      default:
        return route.fulfill({ status: 404, json: {} });
    }
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/devices");
  const region = page.getByRole("region", {
    name: "LAN neighbors",
    exact: true,
  });
  await expect(region.getByRole("table")).toContainText(ipv6);
  await page.getByLabel("Panel layout").selectOption("workstation");
  const pane = page.locator(".object-browser");
  const filter = pane.getByRole("searchbox");
  const family = pane.getByLabel("Address family");
  const state = pane.getByLabel("NUD state");
  const row = pane.getByRole("button", { name, exact: true });
  const inspector = page.locator(".work-inspector .object-details");
  const reload = region.getByRole("button", { name: "Refresh neighbors" });
  await expect(pane.locator("thead th")).toHaveCount(4);
  await filter.fill("DDDD");
  await expect(pane.locator("tbody tr")).toHaveCount(1);
  await family.selectOption("IPv4");
  await expect(pane.getByRole("table")).toHaveCount(0);
  await expect(pane).toContainText("No matching entries.");
  await filter.clear();
  await state.selectOption("STALE");
  await expect(pane.getByRole("table")).toContainText("192.0.2.1");
  await family.selectOption("");
  await state.selectOption("");
  await row.press("Enter");
  await expect(inspector.getByRole("heading")).toBeFocused();
  await expect(inspector).toContainText(link.mac);
  await expect(
    page
      .locator(".work-inspector")
      .getByText("Keyboard shortcuts", { exact: true }),
  ).toBeHidden();
  await expect(row).toHaveAttribute("aria-expanded", "true");
  await pane.scrollIntoViewIfNeeded();
  if (info.project.name === "chromium")
    await page.screenshot({ path: info.outputPath("object-en-1440.png") });
  expect(reads).toBe(1);
  await reload.click();
  await expect(inspector).toContainText("PROBE");
  await expect(pane.locator("tbody tr").first()).toHaveAttribute(
    "data-selected",
    "true",
  );
  await inspector.getByRole("button", { name: "Close panel" }).click();
  await expect(row).toBeFocused();
  await pane.getByText(link.mac, { exact: true }).click();
  await expect(inspector).toBeVisible();
  await reload.click();
  await expect(inspector).toContainText("No longer in the list");
  await expect(inspector).not.toContainText(link.mac);
  await expect(inspector).not.toContainText("02:00:00:00:00:13");
  await inspector.getByRole("button", { name: "Close panel" }).click();
  await expect(filter).toBeFocused();
  await row.click();
  await reload.click();
  await expect(inspector).toContainText("No longer in the list");
  await expect(pane.locator("tbody tr")).toHaveCount(0);
  await inspector.getByRole("button", { name: "Close panel" }).click();
  await expect(filter).toBeFocused();
  await reload.click();
  await expect(row).toBeVisible();
  await page.locator(".locale-control select").selectOption("ru");
  const sheet = page.locator("dialog[open] .object-details");
  for (const width of [320, 360, 390, 768, 1024, 1279]) {
    await page.setViewportSize({ width, height: 844 });
    await row.scrollIntoViewIfNeeded();
    if (width === 390 && info.project.name === "chromium")
      await page.screenshot({ path: info.outputPath("object-ru-390.png") });
    await row.click();
    await expect(sheet.getByRole("heading")).toHaveText(name);
    expect(await page.evaluate(measureTargets)).toMatchObject({
      small: 0,
      covered: 0,
      overlaps: 0,
      excess: 0,
    });
    expect(
      await sheet.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    ).toBe(true);
    if (width === 390) {
      if (info.project.name === "chromium")
        await page.screenshot({
          path: info.outputPath("object-inspector-ru-390.png"),
        });
      await page.setViewportSize({ width: 844, height: 390 });
      await expect(sheet).toContainText(link.mac);
      await page.setViewportSize({ width: 1440, height: 900 });
      await expect(inspector).toContainText(name);
      await page.setViewportSize({ width, height: 844 });
      await expect(sheet).toContainText(name);
    }
    if (width === 320)
      await sheet.getByRole("button", { name: "Назад" }).click();
    else if (width === 768) await page.keyboard.press("Escape");
    else await page.goBack();
    await expect(row).toBeFocused();
  }
  expect(reads).toBe(5);
  expect(writes).toEqual([]);
  expect(
    await page.evaluate(() =>
      JSON.stringify([history.state, sessionStorage, localStorage]),
    ),
  ).not.toContain(ipv6);
}
