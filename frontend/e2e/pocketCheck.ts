import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkPocket({ page }: { page: Page }, info: TestInfo) {
  const changes: string[] = [];
  await page.route("**/api/**", (route) => {
    const request = route.request();
    if (request.method() !== "GET") changes.push(request.method());
    switch (new URL(request.url()).pathname) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/transaction":
        return route.fulfill({
          json: {
            server_time: new Date().toISOString(),
            can_confirm: false,
            transaction: {
              id: "a".repeat(32),
              stage: "pending",
              kind: "static-wan",
              deadline: new Date(Date.now() + 90000).toISOString(),
            },
          },
        });
      default:
        return route.fulfill({ status: 404, json: { error: "unavailable" } });
    }
  });
  await page.goto("/containers");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const bar = page.locator(".pocket-bar");
  const menu = bar.getByRole("button", { name: "Menu", exact: true });
  const popup = page.locator("dialog[open]");
  const title = page.locator("main h1");
  const timer = page.locator("#network-transaction");
  const search = page.locator(".work-search");
  const side = page.locator(".compact-inspector");
  await expect(timer.getByRole("timer")).toBeVisible();
  await expect(bar.locator(":scope > :is(a,button)")).toHaveCount(4);
  for (const [width, height] of [
    [320, 720],
    [360, 780],
    [390, 844],
    [768, 1024],
    [844, 390],
    [1023, 768],
  ]) {
    await page.setViewportSize({ width, height });
    const geo = await page.evaluate(measureTargets);
    expect(geo, String(width)).toMatchObject({
      small: 0,
      covered: 0,
      overlaps: 0,
      excess: 0,
    });
    await menu.tap();
    await expect(popup.locator("#page-navigation a")).toHaveCount(15);
    expect(await page.evaluate(measureTargets)).toMatchObject({
      small: 0,
      covered: 0,
      overlaps: 0,
      excess: 0,
    });
    await page.goBack();
    await expect(popup).toHaveCount(0);
    await expect(menu).toBeFocused();
    await expect(title).toHaveText("Containers");
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await side.tap();
  await expect(popup).toContainText("/containers");
  await popup.getByRole("button", { name: "Back" }).tap();
  await expect(side).toBeFocused();
  await menu.tap();
  await popup.getByRole("link", { name: "Devices", exact: true }).tap();
  await expect(title).toHaveText("Devices");
  await expect(title).toBeFocused();
  await bar.getByRole("button", { name: "Opened" }).tap();
  await expect(popup.getByRole("link")).toHaveCount(2);
  await popup.getByRole("link", { name: "Containers", exact: true }).tap();
  await expect(title).toHaveText("Containers");
  await menu.tap();
  await popup.getByText("Review pending network change").tap();
  await expect(timer).toBeFocused();
  await expect(timer.getByRole("timer")).toBeVisible();
  await search.tap();
  const field = popup.getByRole("textbox");
  await field.fill("портейнер");
  await page.setViewportSize({ width: 844, height: 390 });
  await page.evaluate(() => {
    const root = document.documentElement;
    for (const [side, inset] of Object.entries({
      left: 38,
      right: 38,
      top: 8,
      bottom: 12,
    }))
      root.style.setProperty("--safe-" + side, inset + "px");
    const viewport = window.visualViewport!;
    Object.defineProperties(viewport, {
      height: { configurable: true, value: 205 },
      offsetTop: { configurable: true, value: 18 },
    });
    viewport.dispatchEvent(new Event("resize"));
  });
  await expect
    .poll(() =>
      popup.evaluate((el) => {
        const r = el.getBoundingClientRect();
        return r.left >= 38 && r.right <= 806 && r.top >= 26 && r.bottom <= 211;
      }),
    )
    .toBe(true);
  await expect(field).toBeFocused();
  await expect
    .poll(() =>
      field.evaluate((el) => {
        const r = el.getBoundingClientRect();
        return (
          document.elementFromPoint(
            r.left + r.width / 2,
            r.top + r.height / 2,
          ) === el
        );
      }),
    )
    .toBe(true);
  await popup.getByText("Review pending network change").tap();
  await expect(timer).toBeFocused();
  await page.evaluate(() => {
    const root = document.documentElement;
    for (const side of ["left", "right", "top", "bottom"])
      root.style.removeProperty("--safe-" + side);
    Reflect.deleteProperty(window.visualViewport!, "height");
    Reflect.deleteProperty(window.visualViewport!, "offsetTop");
    window.visualViewport!.dispatchEvent(new Event("resize"));
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("Language").selectOption("ru");
  await page.locator(".navigation-toggle").tap();
  await expect(popup).toBeVisible();
  await expect(popup.getByRole("link")).toHaveCount(15);
  expect(
    await popup
      .locator("h2")
      .first()
      .evaluate((el) => el.clientHeight < 30),
  ).toBe(true);
  if (info.project.name === "chromium")
    await page.screenshot({ path: info.outputPath("pocket-menu-ru.png") });
  await page.keyboard.press("Escape");
  await expect(page.locator(".navigation-toggle")).toBeFocused();
  await page.setViewportSize({ width: 1024, height: 768 });
  await expect(bar).toHaveCount(0);
  await expect(page.locator("#page-navigation a")).toHaveCount(15);
  await expect(timer.getByRole("timer")).toBeVisible();
  expect(changes).toEqual([]);
}
