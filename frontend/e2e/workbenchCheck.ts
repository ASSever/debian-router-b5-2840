import { expect, test, type Page, type TestInfo } from "@playwright/test";
import { registeredPages } from "./mobileMatrix";

export async function checkWorkbench({ page }: { page: Page }, info: TestInfo) {
  test.setTimeout(80000);
  const requests: string[] = [];
  await page.route("**/api/**", (r) => {
    const path = new URL(r.request().url()).pathname;
    if (path === "/api/auth/session")
      return r.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/network/transaction")
      return r.fulfill({
        json: {
          transaction: null,
          can_confirm: false,
          server_time: new Date().toISOString(),
        },
      });
    requests.push(r.request().method() + " " + path);
    return r.fulfill({ status: 404, json: { error: "unavailable" } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/containers");
  await page.getByLabel("Panel layout").selectOption("workstation");
  await expect(page.locator(".work-group")).toHaveCount(5);
  const routes = await registeredPages(page);
  const search = page.getByRole("button", { name: "Search sections" });
  const field = page.getByRole("textbox", { name: "Search sections" });
  const nav = page.locator("#page-navigation");
  const title = page.locator("main h1");
  const body = page.locator("main");
  const inspector = page.locator(".work-inspector");
  const header = page.locator(".topbar");
  await expect(header).toHaveCSS("height", "50px");
  await expect(nav).toHaveCSS("width", "220px");
  await expect(inspector).toHaveCSS("width", "310px");
  await expect(page.locator("button.compact-inspector")).toBeHidden();
  await expect(page.locator(".page-footer")).toHaveCSS("height", "30px");
  await expect(header.getByRole("button", { name: "Sign out" })).toBeVisible();
  await page.locator(".skip-navigation").press("Enter");
  await expect(title).toBeFocused();
  await page.getByRole("button", { name: "Collapse menu" }).click();
  await expect(nav).toBeHidden();
  await page.getByRole("button", { name: "Expand menu" }).press("Enter");
  await expect(nav).toBeVisible();
  await page.waitForLoadState("networkidle");
  const before = requests.slice();
  await search.press("Enter");
  await expect(field).toBeFocused();
  for (const [term, section] of [
    ["портейнер", "Containers"],
    ["wireguard", "VPN"],
    ["pppoe", "Internet"],
    ["DNS", "LAN"],
    ["резервации", "Devices"],
  ]) {
    await field.fill(term);
    await expect(page.locator(".search-results")).toContainText(section);
  }
  await field.fill("no-results-fixture");
  await expect(page.locator(".section-search [role=status]")).toBeVisible();
  await field.fill("WireGuard");
  if (info.project.name === "chromium")
    await page.screenshot({ path: info.outputPath("section-search.png") });
  await field.press("ArrowDown");
  await expect(page.locator(".search-results button").first()).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(search).toBeFocused();
  expect(requests).toEqual(before);
  await page.evaluate(() =>
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "л", code: "KeyK", ctrlKey: true }),
    ),
  );
  await expect(field).toBeFocused();
  await field.press("Escape");
  await expect(search).toBeFocused();
  for (const width of [1440, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    if (width === 1024) {
      await expect(inspector).toBeHidden();
      await expect(header).toHaveCSS("height", "50px");
      const button = page.getByRole("button", {
        name: "Inspector",
        exact: true,
      });
      await button.press("Enter");
      await expect(
        page.getByRole("dialog", { name: "Inspector" }),
      ).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(button).toBeFocused();
    }
    for (const { path, title: heading } of routes) {
      await nav.locator('a[href="' + path + '"]').press("Enter");
      await expect(title).toHaveText(heading);
      await expect(nav.locator('a[aria-current="page"]')).toHaveText(heading);
      await expect(title).toBeFocused();
      expect(
        await body.evaluate(
          (el) =>
            el.clientWidth > 0 &&
            document.documentElement.scrollWidth <= innerWidth + 1,
        ),
      ).toBe(true);
    }
    for (const { path, title: heading } of routes) {
      await page.keyboard.press(width === 1440 ? "Control+k" : "Meta+k");
      await expect(field).toBeFocused();
      await expect(field).toHaveValue("");
      await field.fill(heading);
      await field.press("Enter");
      await expect(title).toHaveText(heading);
      await expect(title).toBeFocused();
      expect(new URL(page.url()).pathname).toBe(path);
    }
  }
  expect(requests.filter((r) => !r.startsWith("GET "))).toEqual([]);
}
