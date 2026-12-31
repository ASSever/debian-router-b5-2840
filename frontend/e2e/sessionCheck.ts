import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkSession({ page }: { page: Page }, info: TestInfo) {
  let access: "out" | "replace" | "unavailable" = "out";
  const reads: string[] = [];
  page.on("request", (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith("/api/") && !path.startsWith("/api/auth/"))
      reads.push(path);
  });
  await page.route("**/api/auth/session", (r) => {
    if (r.request().method() === "DELETE") access = "out";
    if (access === "replace")
      return r.fulfill({
        json: { authenticated: true, must_change_password: true },
      });
    return r.fulfill({
      status: access === "out" ? 401 : 503,
      json: {
        error: access === "out" ? "unauthorized" : "service_unavailable",
      },
    });
  });
  await page.route("**/api/auth/login", (r) =>
    r.fulfill({ status: 401, json: { error: "invalid_credentials" } }),
  );
  await page.goto("/internet");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const form = page.locator(".dashboard-login");
  const current = form.locator("[name=password]");
  await expect(page.locator("nav")).toHaveCount(0);
  await expect(page.getByText("API online")).toBeVisible();
  await expect(page.locator("h1")).toHaveText("Router access");
  await page.locator(".skip-navigation").press("Enter");
  await page.keyboard.press("Tab");
  await expect(current).toBeFocused();
  await current.fill("invalid-fixture");
  await current.press("Enter");
  await expect(page.getByRole("alert")).toHaveText(
    "The administrator password is incorrect.",
  );
  await expect(current).toHaveValue("");
  await page.getByLabel("Language").selectOption("ru");
  await expect(page.getByRole("alert")).not.toContainText("password");
  await page.reload();
  const geometry = async () => {
    for (const [width, height] of [
      [1440, 900],
      [390, 844],
      [320, 640],
      [844, 390],
    ]) {
      await page.setViewportSize({ width, height });
      await expect(current).toBeVisible();
      expect(await page.evaluate(measureTargets)).toMatchObject({
        small: 0,
        covered: 0,
        overlaps: 0,
        excess: 0,
      });
      if (
        info.project.name === "chromium" &&
        (width === 1440 || width === 390)
      ) {
        await page.screenshot({
          path: info.outputPath(`preview-access-${access}-${width}.png`),
          animations: "disabled",
        });
      }
    }
  };
  await expect(page.locator(".status-badge--online")).toBeVisible();
  await geometry();
  access = "replace";
  await page.reload();
  await expect(current).toHaveAccessibleDescription(/временный пароль/);
  await geometry();
  await page.locator(".locale-control select").selectOption("en");
  await current.fill("temporary-fixture");
  await page.getByLabel("New password").fill("replacement-fixture");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("New password")).toHaveCount(0);
  await expect(current).toHaveValue("");
  access = "unavailable";
  await page.reload();
  await expect(page.getByRole("alert")).toContainText("Unable to check");
  access = "out";
  await page.getByRole("button", { name: "Check session" }).click();
  await expect(current).toBeVisible();
  expect(reads).toEqual([]);
}
