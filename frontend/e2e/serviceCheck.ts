import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkServices({ page }: { page: Page }, info: TestInfo) {
  const endpoint = "/api/services",
    journal = "/api/diagnostics/journal",
    unit = "debian-router-monitor.service";
  const item = {
    installed: true,
    enabled: "enabled",
    active: true,
    failed: false,
    state: "active",
    actions: ["stop", "restart", "disable"],
    dependencies: [],
    revision: "1".repeat(64),
  };
  const locked = {
    ...item,
    id: "api",
    actions: ["stop"],
    dependencies: ["agent"],
  };
  const monitor = { ...item, id: "monitor" };
  let revision = 1,
    reads = 0,
    posts = 0,
    journalReads = 0,
    bad = false,
    denied = false;
  const now = () => ({ ...monitor, revision: String(revision).repeat(64) });
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname,
      post = req.method() === "POST";
    const send = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (path === "/api/auth/session")
      return send({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return send({
        transaction: null,
        can_confirm: false,
        server_time: new Date().toISOString(),
      });
    if (path === "/api/dashboard") return send({ stale: false, points: [] });
    if (path === endpoint && post) {
      const { id, action, confirm, revision: current } = req.postDataJSON();
      expect({ id, action, confirm, current }).toEqual({
        id: "monitor",
        action: "restart",
        confirm: true,
        current: now().revision,
      });
      posts++;
      revision++;
      if (posts === 1) return route.abort("timedout");
      if (posts === 2) {
        const reply = now();
        revision++;
        return send(reply);
      }
      return send(now());
    }
    if (path === endpoint) {
      reads++;
      if (bad) return send([now(), now()]);
      return send([
        locked,
        now(),
        { ...locked, id: "management", dependencies: [], actions: [] },
      ]);
    }
    if (path === journal) {
      expect(post).toBe(false);
      journalReads++;
      return send(
        denied
          ? ["ssh.service"]
          : ["debian-router-api.service", unit, "ifup@test0.service"],
      );
    }
    return send({}, 404);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/services");
  const panel = page.locator(".service-panel"),
    row = panel.locator('[data-service="monitor"]'),
    refresh = panel.locator("[data-services-refresh]");
  await expect(row).toBeVisible();
  await expect(panel.locator('[data-service="api"] [data-action]')).toHaveCount(
    0,
  );
  await expect(row.locator("[data-action]")).toHaveCount(3);
  await expect(panel.locator("table")).toBeVisible();
  const restart = row.locator('[data-action="restart"]'),
    form = panel.locator("form");
  await restart.click();
  await expect(form).toContainText(unit);
  await expect(form).toContainText("Checks will pause");
  await expect(form.locator("input")).toBeFocused();
  await form.locator("input").fill("stale-fixture");
  revision++;
  await refresh.click();
  await expect(form.getByRole("alert")).toContainText("Service state changed");
  await expect(form.locator('[type="submit"]')).toBeDisabled();
  await expect(form.locator("input")).toHaveValue("");
  await form.getByRole("button", { name: "Cancel" }).click();
  await expect(restart).toBeFocused();
  expect(posts).toBe(0);
  bad = true;
  await refresh.click();
  await expect(restart).toBeDisabled();
  await expect(panel.getByRole("alert")).toContainText("unavailable");
  bad = false;
  await refresh.click();
  await expect(restart).toBeEnabled();
  for (const notice of [
    "Service result unknown",
    "Service state changed",
    "Service state verified.",
  ]) {
    await restart.click();
    await form.locator("input").fill("synthetic-value");
    const n = reads;
    await form.locator('[type="submit"]').click();
    await expect(panel).toContainText(notice);
    await expect.poll(() => reads).toBeGreaterThan(n);
    await expect(restart).toBeEnabled();
    await expect(form).toHaveCount(0);
  }
  expect(posts).toBe(3);
  await row.locator("a").click();
  await expect(page).toHaveURL(/\/diagnostics$/);
  const select = page.locator('[name="journal-unit"]');
  await expect(select).toHaveValue(unit);
  expect(journalReads).toBe(1);
  await page.goBack();
  await panel.locator('[data-service="management"] a').click();
  await expect(select).toHaveValue("ifup@test0.service");
  await page.goBack();
  denied = true;
  await row.locator("a").click();
  await expect(select).toHaveValue("");
  await expect(page.locator("[data-journal-read]")).toBeDisabled();
  await page.goBack();
  const filter = panel.locator('[type="search"]');
  await filter.fill("monitor");
  await expect(panel.locator("[data-service]")).toHaveCount(1);
  await filter.fill("");
  await page.locator(".locale-control select").selectOption("ru");
  await restart.click();
  await expect(form).toContainText("Монитор доступности");
  for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
    await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
    await form.locator("input").scrollIntoViewIfNeeded();
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("service-ru-" + width + ".png"),
      });
  }
  expect(posts).toBe(3);
}
