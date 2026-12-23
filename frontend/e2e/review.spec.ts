import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://router.test") return route.abort();
    if (url.pathname === "/healthz")
      return route.fulfill({ json: { status: "ok" } });
    if (url.pathname === "/api/auth/session")
      return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    if (url.pathname.startsWith("/api/")) return route.abort();
    if (["/assets/app.js", "/assets/app.css"].includes(url.pathname))
      return route.fulfill({ path: "dist" + url.pathname });
    if (route.request().isNavigationRequest())
      return route.fulfill({ path: "dist/index.html" });
    return route.abort();
  });
});

test("keyboard bypass, translated titles and direct links", async ({
  page,
}) => {
  await page.goto("/internet");
  await expect(page).toHaveTitle("Internet — Debian Router");
  const skip = page.getByRole("button", { name: "Skip to page content" });
  await skip.focus();
  await expect(skip).toBeInViewport();
  await page.keyboard.press("Enter");
  await expect(page.locator("h1")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(
    page.getByLabel("Administrator password", { exact: true }),
  ).toBeFocused();
  await page.getByLabel("Language").selectOption("ru");
  await expect(page).toHaveTitle("Интернет — Debian Router");
  await page.getByRole("link", { name: "Система", exact: true }).click();
  await expect(page.locator("h1")).toBeFocused();
  await expect(page).toHaveTitle("Система — Debian Router");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("lang", "ru");
  await expect(
    page.getByRole("button", { name: "Перейти к содержимому страницы" }),
  ).toHaveCount(1);
});

test("first sign-in explains password replacement in both languages", async ({
  page,
}) => {
  await page.route("**/api/auth/session", (route) =>
    route.fulfill({
      json: { authenticated: true, must_change_password: true },
    }),
  );
  await page.goto("/");
  await expect(
    page.locator("input[name=password]"),
  ).toHaveAccessibleDescription(/temporary password/);
  await page.getByLabel("Language").selectOption("ru");
  await expect(
    page.locator("input[name=password]"),
  ).toHaveAccessibleDescription(/временный пароль/);
  await expect(page.locator("input[autocomplete=new-password]")).toBeVisible();
});

test.describe("small touch screen", () => {
  test.use({ hasTouch: true, viewport: { width: 320, height: 720 } });
  test("menu, Escape, history and recovery after session outage", async ({
    page,
  }) => {
    const session = "**/api/auth/session";
    await page.route(session, (route) =>
      route.fulfill({ status: 503, json: { error: "service_unavailable" } }),
    );
    await page.goto("/");
    await expect(page.getByRole("alert")).toBeVisible();
    await page.unroute(session);
    await page.getByRole("button", { name: "Check session" }).tap();
    await expect(
      page.locator("input[autocomplete=current-password]"),
    ).toBeVisible();
    const menu = page.getByRole("button", { name: "Menu" });
    await menu.tap();
    await expect(page.locator("nav a")).toHaveCount(15);
    await page.locator("nav a").first().focus();
    await page.keyboard.press("Escape");
    await expect(menu).toBeFocused();
    await expect(page.locator("nav")).toBeHidden();
    await menu.tap();
    await page.getByRole("link", { name: "Diagnostics", exact: true }).tap();
    await expect(page.locator("h1")).toHaveText("Diagnostics");
    await expect(menu).toHaveAttribute("aria-expanded", "false");
    await page.goBack();
    await expect(page.locator("h1")).toHaveText("Overview");
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(320);
  });
});
