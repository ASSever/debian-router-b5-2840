import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkIGD({ page }: { page: Page }, info: TestInfo) {
  page.setDefaultTimeout(7500);
  const path = "/api/network/firewall/igd";
  const revision = "a".repeat(64);
  const writes: unknown[] = [];
  let id = "A".repeat(26),
    reads = 0,
    mode = "active",
    fail = "",
    deadline = Date.now() + 360000;
  await page.route("**/api/**", (route) => {
    const request = route.request(),
      url = new URL(request.url()).pathname;
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    const now = new Date().toISOString();
    if (request.method() !== "GET") {
      writes.push(request.postDataJSON());
      if (url !== path) return route.abort();
      if (fail === "conflict") {
        id = "C".repeat(26);
        return reply({}, 409);
      }
      mode = "off";
      return route.abort();
    }
    if (url === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (url === "/api/config/operation")
      return reply({ stage: "idle", server_time: now });
    if (url === "/api/network/transaction")
      return reply({ transaction: null, server_time: now, can_confirm: false });
    if (url === "/api/network/lan/devices")
      return reply({
        devices: [],
        observed_at: null,
        stale: false,
        truncated: false,
        unavailable: [],
      });
    if (url === "/api/network/firewall")
      return reply({ enabled: false, wan: "uplink" });
    if (url !== path) return reply({}, 404);
    reads++;
    if (fail === "read") return reply({}, 503);
    const grant = {
      ID: id,
      Source: "192.0.2.10",
      Target: "192.0.2.10",
      Owner: "02:00:00:00:00:10",
      Internal: 40001,
      External: 40000,
      Protocol: "TCP",
      Expires: new Date(deadline).toISOString(),
    };
    return reply({
      state: mode,
      revision,
      now,
      permissions: { client_a: true, client_b: true },
      grants:
        mode === "active" && Date.now() < deadline
          ? [
              grant,
              {
                ...grant,
                ID: "D".repeat(26),
                Protocol: "UDP",
                Source: "192.0.2.11",
                Target: "192.0.2.11",
                Owner: "02:00:00:00:00:11",
              },
            ]
          : [],
    });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/firewall");
  const area = page.locator(".igd"),
    a = area.locator('[data-client="a"]'),
    b = area.locator('[data-client="b"]');
  const button = (name: string) =>
    area.getByRole("button", { name, exact: true });
  await expect(a).toContainText("TCP · WAN 40000");
  await expect(b).toContainText("UDP · WAN 40000");
  await expect(b.locator("time")).toContainText("UTC");
  await b.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/devices\?igd=b$/);
  await expect(b).toBeFocused();
  await expect(b).toContainText("UDP · WAN 40000");
  await b.getByRole("link").click();
  await expect(page).toHaveURL(/firewall\?igd=b$/);
  await expect(b).toBeFocused();
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru")
      await expect(area).toContainText("Подтверждённые аренды · 2");
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await a.evaluate((e) => e.scrollIntoView({ block: "start" }));
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        language === "ru" &&
        [390, 1440].includes(width)
      ) {
        await a.evaluate((e) =>
          e.scrollIntoView({ block: "start", behavior: "instant" }),
        );
        await page.screenshot({
          path: info.outputPath("igd-" + width + ".png"),
        });
      }
    }
  }
  const revoke = a.getByRole("button", { name: "Revoke lease" }),
    confirm = button("Confirm change");
  await revoke.click();
  await expect(confirm).toBeFocused();
  await button("Cancel").click();
  await expect(revoke).toBeFocused();
  await revoke.click();
  id = "B".repeat(26);
  await button("Refresh UPnP").click();
  await expect(confirm).toBeDisabled();
  await button("Cancel").click();
  await expect(area.locator("h3")).toBeFocused();
  expect(writes).toEqual([]);
  fail = "conflict";
  await revoke.click();
  await confirm.click();
  await expect(area.getByText(/record changed/)).toBeVisible();
  expect(writes).toEqual([
    { action: "revoke", revision, id: "B".repeat(26), confirm: true },
  ]);
  fail = "read";
  await button("Refresh UPnP").click();
  await expect(area.getByRole("alert")).toBeVisible();
  await expect(a.getByRole("link")).toHaveCount(0);
  await expect(revoke).toHaveCount(0);
  await expect(button("Disable UPnP")).toBeEnabled();
  fail = "";
  deadline = Date.now() + 2450;
  await button("Retry").click();
  await revoke.click();
  await expect(confirm).toBeDisabled();
  await expect(area.locator(".igd-lease")).toHaveCount(0);
  await button("Cancel").click();
  expect(writes).toHaveLength(1);
  const visibility = (hidden: boolean) =>
    page.evaluate((h) => {
      Object.defineProperty(document, "hidden", {
        configurable: true,
        value: h,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    }, hidden);
  await visibility(true);
  const stop = reads;
  await page.waitForTimeout(3300);
  expect(reads).toBe(stop);
  await visibility(false);
  await expect.poll(() => reads).toBeGreaterThan(stop);
  await button("Disable UPnP").click();
  await confirm.click();
  await expect(area.getByText("UPnP is off", { exact: false })).toBeVisible();
  await expect(area.getByText(/Change not confirmed/)).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual({ action: "disable", revision, confirm: true });
  mode = "offline";
  await button("Refresh UPnP").click();
  await expect(area).toContainText("No isolated segment");
  await expect(area.getByRole("link")).toHaveCount(0);
  await expect(area.getByRole("button")).toHaveCount(1);
}
