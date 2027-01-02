import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function maintenanceCheck(
  { page }: { page: Page },
  info: TestInfo,
) {
  const initial = {
    allowed: "",
    revision: "a".repeat(64),
    api_version: "1.1.0",
    agent_version: "1.1.0",
    debian: "13.4",
    kernel: "6.12.0-amd64",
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
    maintenance: {
      installed: 52,
      available: 0,
      age_hours: null,
      busy: false,
      interrupted: false,
      reboot: true,
      low_space: null,
    },
  };
  let current = initial,
    stale = true,
    down = false,
    reads = 0,
    metrics = 0;
  const writes: string[] = [];
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      path = new URL(r.url()).pathname;
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (path === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return reply({
        transaction: null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (path === "/api/dashboard") {
      metrics++;
      return reply({
        stale,
        points: [
          {
            sampled_at: initial.clock,
            system: {
              cpu_percent: 0,
              temperature_c: null,
              memory: { used_bytes: 2 ** 30, total_bytes: 2 ** 32 },
              disk: null,
            },
          },
        ],
      });
    }
    if (path === "/api/system") {
      if (r.method() === "GET") {
        reads++;
        return down ? reply({}, 503) : reply(current);
      }
      const { action, value, revision, confirm } = r.postDataJSON();
      expect({ action, revision, confirm }).toEqual({
        action: current.allowed,
        revision: current.revision,
        confirm: true,
      });
      writes.push(action);
      current = { ...initial, revision: "b".repeat(64) };
      if (action === "timezone") {
        expect(value).toBe("Europe/Paris");
        return reply({ error: "system_changed" }, 409);
      }
      if (action === "ntp") {
        expect(value).toBe("no");
        return route.abort();
      }
      if (action === "hostname")
        return reply({ ...current, hostname: "other" });
      expect(action).toBe("reboot");
      expect(value).toBe("");
      current = { ...current, rebooting: true };
      return reply(current, 202);
    }
    return reply({}, 503);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/system");
  const panel = page.locator("[data-system]");
  const locale = page.locator(".locale-control select");
  await locale.selectOption("en");
  const refresh = panel.getByRole("button", { name: "Refresh", exact: true });
  const input = panel.locator('[name="value"]');
  const submit = panel.locator("[data-system-apply]");
  const password = panel.locator('[name="password"]');
  const confirm = panel.locator('[name="confirm"]');
  async function send() {
    await password.fill("fixture");
    await confirm.check();
    await submit.press("Enter");
  }
  await expect(panel.locator("li")).toHaveCount(4);
  await expect(panel.locator("form")).toHaveCount(0);
  await expect(panel.locator(".node-packages dd").first()).toHaveText("0");
  await expect(panel.locator(".node-packages dd").nth(3)).toHaveText("Unknown");
  expect(metrics).toBe(0);
  const resources = panel.locator("[data-resources]");
  await resources.locator("button").click();
  await expect(resources.getByRole("alert")).toBeVisible();
  stale = false;
  await resources.locator("button").click();
  await expect(resources.locator("dd").first()).toHaveText("0 %");
  await expect(resources.locator("dd").nth(2)).toContainText("1 GiB / 4 GiB");
  await expect(resources.locator("dd").last()).toHaveText("Unavailable");
  current = { ...initial, allowed: "timezone", pending: true };
  await refresh.click();
  await expect(panel.getByRole("alert")).toContainText("Pending operation");
  await expect(input).toHaveCount(0);
  current = { ...current, pending: false };
  await refresh.click();
  await expect(input).toBeEnabled();
  await input.fill("Europe/Paris");
  await refresh.click();
  const guard = page.getByRole("dialog", { name: "Unsaved changes" });
  await guard.getByText("Stay on this page").click();
  await expect(input).toHaveValue("Europe/Paris");
  expect(reads).toBe(3);
  for (const lang of ["ru", "en"]) {
    await locale.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await panel.evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      await expect(input).toHaveValue("Europe/Paris");
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("system-" + width + ".png"),
        });
    }
  }
  await submit.click();
  expect(writes).toEqual([]);
  await send();
  await expect(panel.locator(".node-feedback")).toContainText("Permit expired");
  await expect(password).toHaveCount(0);
  await expect(refresh).toBeEnabled();
  current = { ...initial, allowed: "ntp" };
  await refresh.click();
  await input.selectOption("no");
  await send();
  await expect(panel.locator(".node-feedback")).toContainText(
    "Outcome unknown",
  );
  await expect(refresh).toBeEnabled();
  current = { ...initial, allowed: "hostname" };
  await refresh.click();
  await input.fill("node");
  await send();
  await expect(panel.locator(".node-feedback")).toContainText(
    "Outcome unknown",
  );
  await expect(refresh).toBeEnabled();
  down = true;
  await refresh.click();
  await expect(panel.getByRole("alert")).toContainText("Unable to read");
  down = false;
  current = { ...initial, allowed: "reboot" };
  await refresh.click();
  await expect(panel.getByRole("alert")).toContainText("SSH");
  await send();
  await expect(panel.locator(".node-feedback")).toContainText("Waiting");
  await expect(refresh).toBeDisabled();
  current = { ...initial, boot_id: "e" + initial.boot_id.slice(1) };
  await expect(panel.locator(".node-feedback")).toContainText("Reconnected", {
    timeout: 9500,
  });
  await expect(panel.locator("[data-boot-id]")).toHaveText(current.boot_id);
  expect(metrics).toBe(2);
  expect(writes).toEqual(["timezone", "ntp", "hostname", "reboot"]);
}
