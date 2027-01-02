import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";
import type { UpdateStatus } from "../src/updateStatus";

export async function updateCheck({ page }: { page: Page }, info: TestInfo) {
  const initial = "1.1.0-rc.12",
    target = "1.1.0";
  const system = {
    allowed: "",
    revision: "a".repeat(64),
    api_version: initial,
    agent_version: initial,
    debian: "13.4",
    kernel: "6.12",
    hostname: "edge",
    clock: "2026-03-04T20:01:00+03:00",
    zone: "Europe/Moscow",
    ntp: true,
    synchronized: true,
    uptime_seconds: 345678,
    boot_id: "52abd450-0322-469e-94af-5f92c0b4ec1c",
    pending: false,
    rebooting: false,
    updates: 0,
  };
  const ready: UpdateStatus = {
    current: initial,
    available: target,
    revision: "1".repeat(32),
    sha256: "2".repeat(64),
    commit: "3".repeat(40),
    notes: "Update " + "x".repeat(240),
    changed: Math.floor(Date.now() / 1000),
    phase: "ready",
  };
  let status: UpdateStatus = { ...ready, available: "1.0.0" };
  const writes: string[] = [];
  let refusal = 0,
    down = false,
    loss = false,
    reads = 0;
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    const reply = (json: unknown, code = 200) =>
      route.fulfill({ json, status: code });
    if (path === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return reply({
        transaction: null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (path === "/api/system") return reply(system);
    if (path !== "/api/system/update") return reply({}, 503);
    if (req.method() === "GET") {
      reads++;
      return down ? reply({}, 503) : reply(status);
    }
    const body = req.postDataJSON();
    writes.push(body.action);
    expect(body.revision).toBe(status.revision);
    if (refusal) return reply({}, refusal);
    if (body.action === "check") {
      expect(Object.keys(body).sort()).toEqual(["action", "revision"]);
      status = {
        current: initial,
        phase: "checking",
        changed: ready.changed,
        revision: "5".repeat(32),
      };
    } else {
      expect(body).toEqual({
        action: "install",
        revision: ready.revision,
        confirm: true,
        password: "fixture",
      });
      status = { ...ready, phase: "activating", revision: "6".repeat(32) };
      if (loss) {
        down = true;
        return route.abort();
      }
    }
    return reply(status, 202);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/system");
  const locale = page.locator(".locale-control select");
  await locale.selectOption("en");
  const panel = page.locator("[data-update]"),
    result = panel.locator("[data-result]"),
    refresh = panel.locator("[data-update-refresh]"),
    check = panel.locator("[data-update-check]"),
    install = panel.locator("[data-update-install]"),
    password = panel.locator("[name=password]"),
    approve = panel.locator("[name=confirm]");
  const review = async () => {
    status = ready;
    await refresh.click();
    await expect(install).toBeEnabled();
    await expect(password).toHaveValue("");
    await expect(approve).not.toBeChecked();
  };
  const submit = async () => {
    await password.fill("fixture");
    await approve.check();
    await install.press("Enter");
  };
  await expect(result).toContainText("Invalid update status");
  await expect(install).toHaveCount(0);
  status = ready;
  system.agent_version = "1.0.0";
  await refresh.click();
  await expect(result).toContainText("versions differ");
  await expect(install).toHaveCount(0);
  system.agent_version = initial;
  await review();
  for (const lang of ["ru", "en"]) {
    await locale.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await refresh.focus();
      await panel.evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      await expect
        .poll(() => panel.evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeLessThanOrEqual(1);
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("update-" + width + ".png"),
        });
    }
  }
  await password.fill("fixture");
  await approve.check();
  await panel.getByRole("button", { name: "Clear fields" }).click();
  await expect(password).toHaveValue("");
  await expect(approve).not.toBeChecked();
  status = { ...ready, sha256: "4".repeat(64) };
  await submit();
  await expect(result).toContainText("state changed");
  await review();
  system.pending = true;
  await submit();
  await expect(result).toContainText("System busy");
  system.pending = false;
  expect(writes).toEqual([]);
  await review();
  await check.click();
  await expect(result).toContainText("Checking GitHub");
  await expect(check).toBeDisabled();
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", {
      value: true,
      configurable: true,
    });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  const count = reads;
  status = ready;
  await page.waitForTimeout(3800);
  expect(reads).toBe(count);
  await page.evaluate(() => {
    Reflect.deleteProperty(document, "hidden");
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(install).toBeEnabled();
  for (const [code, message] of [
    [403, "Authentication failed"],
    [409, "state changed"],
    [429, "Please wait"],
  ] as const) {
    refusal = code;
    await submit();
    await expect(result).toContainText(message);
    await expect(install).toHaveCount(0);
    await review();
  }
  refusal = 0;
  await submit();
  await expect(result).toContainText("reconnect automatically");
  status = {
    ...status,
    phase: "installed",
    current: target,
    revision: "7".repeat(32),
  };
  system.api_version = system.agent_version = target;
  await refresh.press("Enter");
  await expect(result).toContainText("differs from");
  status = { ...status, revision: "6".repeat(32) };
  await refresh.click();
  await expect(result).toContainText("Installation verified");
  system.api_version = system.agent_version = initial;
  await review();
  loss = true;
  await submit();
  await expect(result).toContainText("Reconnecting");
  const nav = page.locator("#page-navigation");
  await nav.locator('a[href="/"]').click();
  await expect(panel).toHaveCount(0);
  await nav.locator('a[href="/system"]').click();
  await expect(result).toContainText("Reconnecting");
  status = { ...status, phase: "installed", current: target };
  system.api_version = system.agent_version = target;
  down = false;
  await expect(result).toContainText("Installation verified", {
    timeout: 12500,
  });
  await expect(panel.locator("[data-running]")).toHaveText(target);
  expect(writes).toEqual(["check", ...Array(5).fill("install")]);
}
