import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkContainers(
  { page }: { page: Page },
  info: TestInfo,
) {
  const good = {
    engine: "active",
    socket_unit: "active",
    socket: "present",
    profile: "project",
    portainer: "local",
    docker_tcp: "absent",
  };
  let data = good,
    fail = false,
    writes = 0,
    release: (() => void) | undefined,
    waiting = false;
  await page.route("**/api/**", async (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    if (req.method() !== "GET") writes++;
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/network/transaction")
      return route.fulfill({
        json: {
          transaction: null,
          can_confirm: false,
          server_time: new Date().toISOString(),
        },
      });
    if (path !== "/api/containers")
      return route.fulfill({ status: 404, json: {} });
    if (waiting)
      await new Promise<void>((resolve) => {
        release = resolve;
      });
    return route.fulfill({ json: data, status: fail ? 503 : 200 });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/containers");
  const panel = page.locator('[aria-label="Docker"]'),
    link = panel.locator("a"),
    refresh = panel.locator("[data-container-refresh]");
  await expect(link).toHaveAttribute("href", "https://localhost:19443/");
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  await expect(link).toHaveAttribute("referrerpolicy", "no-referrer");
  for (const [field, value] of Object.entries({
    socket_unit: "inactive",
    engine: "inactive",
    socket: "review",
    profile: "review",
    portainer: "review",
    docker_tcp: "review",
  })) {
    data = { ...good, [field]: value };
    await refresh.click();
    await expect(refresh).toBeEnabled();
    await expect(link).toHaveCount(0);
    data = good;
    await refresh.click();
    await expect(link).toBeVisible();
  }
  fail = true;
  await refresh.click();
  await expect(panel.getByRole("alert")).toBeVisible();
  await expect(link).toHaveCount(0);
  fail = false;
  await refresh.click();
  await expect(link).toBeVisible();
  waiting = true;
  await refresh.click();
  await expect.poll(() => !!release).toBe(true);
  await expect(link).toHaveCount(0);
  waiting = false;
  release?.();
  await expect(link).toBeVisible();
  await page.evaluate(() => {
    const now = performance.now.bind(performance);
    performance.now = () => now() + 30000;
  });
  await link.click();
  await expect(link).toHaveCount(0);
  await refresh.click();
  await expect(link).toBeVisible();
  await page.locator(".locale-control select").selectOption("ru");
  for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
    await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("containers-ru-" + width + ".png"),
      });
  }
  await expect(page.locator("iframe")).toHaveCount(0);
  expect(writes).toBe(0);
}
