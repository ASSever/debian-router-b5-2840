import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkRead({ page }: { page: Page }, info: TestInfo) {
  const writes: string[] = [];
  let leases = 0,
    neighbors = 0,
    posts = 0;
  const setHidden = async (hidden: boolean) => {
    await page.evaluate((value) => {
      Object.defineProperty(document, "hidden", { configurable: true, value });
      document.dispatchEvent(new Event("visibilitychange"));
    }, hidden);
  };
  const observed_at = new Date().toISOString();
  await page.route("**/api/**", (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (
      path === "/api/network/path/editor" &&
      request.method() === "POST" &&
      request.postData() === JSON.stringify({ mode: "read" })
    ) {
      posts++;
      return route.fulfill({ status: 409, json: { error: "revised" } });
    }
    if (request.method() !== "GET") writes.push(request.method());
    switch (path) {
      case "/api/auth/session":
        if (neighbors >= 6) return route.fulfill({ status: 401, json: {} });
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/lan/leases":
        leases++;
        return route.fulfill({
          json: {
            observed_at,
            source_updated_at: observed_at,
            entries: [],
            skipped_rows: 0,
          },
        });
      case "/api/network/lan/neighbors": {
        const attempt = ++neighbors;
        if ([2, 3, 5, 6].includes(attempt))
          return route.fulfill({
            status:
              attempt === 2
                ? 503
                : attempt === 3
                  ? 409
                  : attempt === 5
                    ? 403
                    : 401,
            json: { error: "private-detail" },
          });
        return route.fulfill({
          json: {
            interface: "test",
            observed_at,
            truncated: attempt === 1,
            entries:
              attempt === 1
                ? [{ address: "2001:db8::2", ifindex: 1, state: "reachable" }]
                : [],
          },
        });
      }
      default:
        return route.fulfill({ status: 404, json: {} });
    }
  });
  await page.goto("/devices");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const pane = page.getByRole("region", { name: "LAN neighbors", exact: true });
  const notice = pane.locator(".panel-read");
  const button = pane.getByRole("button", { name: "Refresh neighbors" });
  await expect(notice).toHaveAttribute("data-read", "partial");
  await expect(pane).toContainText("Only the first 256");
  await expect(page.getByText("No active DHCP leases.")).toBeVisible();
  await button.press("Enter");
  await expect(notice).toHaveAttribute("data-read", "stale");
  await expect(pane.getByRole("alert")).toContainText("out of date");
  await expect(pane).toContainText("2001:db8::2");
  await expect(button).toBeFocused();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator(".locale-control select").selectOption("ru");
  await expect(page.locator(".panel-read[data-read=stale]")).toContainText(
    "устареть",
  );
  await page
    .locator(".panel-read[data-read=stale]")
    .evaluate((el) => el.scrollIntoView({ block: "center" }));
  if (info.project.name === "chromium")
    await page.screenshot({ path: info.outputPath("stale-ru.png") });
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height: 844 });
    expect(await page.evaluate(measureTargets)).toMatchObject({
      small: 0,
      covered: 0,
      excess: 0,
      overlaps: 0,
    });
  }
  await page.locator(".locale-control select").selectOption("en");
  await button.click();
  await expect(pane.getByRole("alert")).toContainText("source changed");
  await button.click();
  await expect(notice).toHaveAttribute("data-read", "empty");
  await expect(pane).not.toContainText("2001:db8::2");
  await button.click();
  await expect(notice).toHaveAttribute("data-read", "denied");
  await expect(pane).not.toContainText("private-detail");
  await expect(button).toHaveCount(0);
  await setHidden(true);
  await setHidden(false);
  await setHidden(false);
  expect([leases, neighbors]).toEqual([1, 5]);
  const nav = page.locator("#page-navigation");
  await nav.locator('[href="/routing"]').click();
  const reader = page.locator(".path-editor button[data-read]");
  await expect(reader).toBeVisible();
  await setHidden(true);
  await reader.click();
  await expect(reader).toBeDisabled();
  expect(posts).toBe(0);
  await setHidden(false);
  await setHidden(false);
  await expect(page.locator(".path-editor [role=alert]")).toContainText(
    "session changed",
  );
  expect(posts).toBe(1);
  await setHidden(true);
  await reader.click();
  await expect(reader).toBeDisabled();
  expect(posts).toBe(1);
  await nav.locator('[href="/devices"]').click();
  await expect(page.locator(".path-editor")).toHaveCount(0);
  await setHidden(false);
  await expect(
    page.locator(".dashboard-login input[name=password]"),
  ).toBeVisible();
  expect(posts).toBe(1);
  expect(neighbors).toBe(6);
  expect(writes).toEqual([]);
}
