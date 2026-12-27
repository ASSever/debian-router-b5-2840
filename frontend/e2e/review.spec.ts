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

test("routing exposes its firewall dependency and restores focus after a read", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/api/auth/session", (route) =>
    route.fulfill({
      json: { authenticated: true, must_change_password: false },
    }),
  );
  await page.route("**/api/network/transaction", (route) =>
    route.fulfill({
      json: {
        server_time: new Date().toISOString(),
        transaction: null,
        can_confirm: false,
      },
    }),
  );
  let response = 503;
  const requests: string[] = [];
  await page.route("**/api/network/firewall", (route) => {
    requests.push(route.request().method() + " firewall");
    return route.fulfill({
      status: response,
      json: response === 200 ? { enabled: false } : { error: "unavailable" },
      headers: { "Retry-After": "1" },
    });
  });
  await page.route("**/api/network/routing", (route) => {
    requests.push(route.request().method() + " routing");
    return route.fulfill({
      json: {
        config: { routes: [], ipv6: null },
        observed_routes: [],
        ipv6_active: false,
      },
    });
  });
  await page.goto("/routing");
  const area = page.getByRole("region", {
    name: "Routing settings",
    exact: true,
  });
  const issue = area.getByRole("alert");
  await expect(issue).toContainText("Firewall status is unavailable.");
  await expect(issue).toHaveCSS("color", "rgb(255, 175, 183)");
  await expect(issue).toHaveCSS("background-color", "rgb(70, 40, 49)");
  await expect(issue.locator("[aria-hidden=true]")).toHaveText("⚠");
  expect(await issue.ariaSnapshot()).toContain("alert");
  const retry = area.getByRole("button", { name: "Refresh firewall status" });
  await expect(retry).toBeVisible();
  const before = requests.length;
  response = 429;
  await retry.focus();
  await page.keyboard.press("Enter");
  await expect(issue).toContainText("Too many requests");
  await expect(retry).toBeDisabled();
  await expect(retry).toBeEnabled();
  expect(requests.length).toBe(before + 1);
  response = 200;
  await retry.focus();
  await page.keyboard.press("Enter");
  const empty = area
    .getByRole("status")
    .filter({ hasText: "No routes in the kernel table." });
  await expect(empty).toBeVisible();
  await expect(empty).not.toHaveCSS("color", "rgb(255, 175, 183)");
  await expect(retry).toBeFocused();
  await expect(issue).toHaveCount(0);
  expect(requests.slice(before)).toEqual([
    "GET firewall",
    "GET firewall",
    "GET routing",
  ]);
  await page.getByLabel("Language").selectOption("ru");
  await expect(page.getByText("В таблице ядра нет маршрутов.")).toBeVisible();
  response = 403;
  const action = page.getByRole("button", {
    name: "Обновить состояние экрана",
  });
  await action.click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Нет прав для просмотра" }),
  ).toBeVisible();
  await expect(action).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Выйти", exact: true }),
  ).toBeVisible();
});
