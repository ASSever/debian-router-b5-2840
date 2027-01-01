import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkLanProfile(
  { page }: { page: Page },
  info: TestInfo,
) {
  const base = "/api/network/lan";
  const endpoint = {
    gateway: "192.0.2.1",
    subnet: "192.0.2.0/24",
    prefix: 24,
    url: "https://router.home.arpa:8443/lan",
  };
  const dhcp = {
    enabled: true,
    lease_seconds: 7200,
    gateway: "192.0.2.2",
    dns: ["192.0.2.3", "192.0.2.4"],
    domain: "lab.test",
    ntp: ["192.0.2.5"],
  };
  const config = {
    address: "192.0.2.1/24",
    pool_start: "192.0.2.10",
    pool_end: "192.0.2.100",
    dhcp,
    bridge: { members: ["eth1", "eth2"], stp: true },
  };
  const next = { ...config, pool_start: "192.0.2.20" };
  const revision = "8".repeat(64),
    id = "a".repeat(32);
  const writes: string[] = [];
  let failedReads = 0;
  let previews = 0,
    mode = "badPool",
    stage = "",
    denied = false,
    fail = false;
  const deadline = () => new Date(Date.now() + 220000).toISOString();
  await page.route("**/api/**", (route) => {
    const request = route.request(),
      path = new URL(request.url()).pathname;
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    const transaction = stage
      ? { kind: "lan", id, stage, deadline: deadline() }
      : null;
    if (path === "/api/network/transaction")
      return route.fulfill({
        json: {
          transaction,
          server_time: new Date().toISOString(),
          can_confirm: false,
        },
      });
    if (path === base && request.method() === "GET") {
      if (fail) {
        failedReads++;
        return route.fulfill({ status: 503, json: {} });
      }
      return route.fulfill({
        json: {
          config: stage === "pending" ? next : config,
          endpoint,
          managed: true,
          wan_online: true,
          ready: true,
          interface: "br0",
          addresses: [config.address],
          pending:
            stage === "pending"
              ? { transaction_id: id, expires_at: deadline() }
              : undefined,
          transition: transaction,
        },
      });
    }
    if (path === base + "/preview") {
      expect(request.method()).toBe("POST");
      previews++;
      if (mode === "badPool")
        return route.fulfill({
          status: 400,
          json: { error: "invalid_lan_pool" },
        });
      if (mode === "overlap")
        return route.fulfill({
          status: 409,
          json: {
            error: "lan_overlap",
            prefix: "203.0.113.0/24",
            interfaces: ["wan0"],
            suggestion: {
              address: config.address,
              pool_start: next.pool_start,
              pool_end: next.pool_end,
            },
          },
        });
      const candidate = request.postDataJSON();
      expect(candidate.bridge).toEqual(config.bridge);
      return route.fulfill({
        json: {
          revision,
          endpoint:
            mode === "badEndpoint"
              ? { ...endpoint, url: "https://outside.invalid/" }
              : endpoint,
          current: config,
          candidate,
          reservations: 0,
          port_forwards: 0,
          blocked: [],
          blocked_count: 0,
        },
      });
    }
    if (request.method() === "POST") {
      writes.push(path);
      if (path === base + "/rollback") {
        expect(request.postDataJSON()).toEqual({ transaction_id: id });
        stage = "rolled-back";
        return route.fulfill({ json: { status: stage } });
      }
      expect(path).toBe(base);
      expect(request.postDataJSON()).toEqual({ ...next, revision });
      if (denied)
        return route.fulfill({
          status: 409,
          json: { error: "lan_preview_conflict" },
        });
      stage = "pending";
      return route.abort("connectionreset");
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/lan");
  const root = page.locator("#lan-review");
  const button = (name: string) =>
    root.getByRole("button", { name, exact: true });
  const preview = button("Preview LAN change"),
    apply = button("Apply LAN temporarily");
  const input = (name: string) => root.getByLabel(name, { exact: true });
  const start = input("DHCP pool start"),
    end = input("DHCP pool end"),
    mask = input("LAN prefix or subnet mask");
  await expect(start).toHaveValue("192.0.2.10");
  await start.fill("192.0.2.1");
  await preview.click();
  await expect(start).toBeFocused();
  await expect(start).toHaveAccessibleDescription(/includes the router/);
  await start.fill("192.0.2.20");
  await end.fill("192.0.2.19");
  await preview.click();
  await expect(end).toHaveAttribute("aria-invalid", "true");
  await end.fill("192.0.2.100");
  await input("DHCP advertised gateway").fill("192.0.2.45");
  await preview.click();
  await expect(input("DHCP advertised gateway")).toBeFocused();
  expect(previews).toBe(0);
  await input("DHCP advertised gateway").fill("192.0.2.2");
  await preview.click();
  await expect(start).toHaveAccessibleDescription(/ordered pool/);
  await expect(start).toBeFocused();
  mode = "overlap";
  await preview.click();
  await button("Use 192.0.2.1/24").click();
  await expect(input("Bridge Ethernet ports, separated by commas")).toHaveValue(
    "eth1,eth2",
  );
  await expect(input("DHCP advertised DNS (comma separated)")).toHaveValue(
    "192.0.2.3,192.0.2.4",
  );
  mode = "badEndpoint";
  await preview.click();
  await expect(root).toContainText("The LAN request could not be completed.");
  await expect(apply).toHaveCount(0);
  await expect(page.locator('a[href*="outside.invalid"]')).toHaveCount(0);
  mode = "normal";
  await input("Offer DHCP leases").uncheck();
  await preview.click();
  await expect(apply).toBeDisabled();
  await root.getByLabel(/Stop DHCP offers/).check();
  await expect(apply).toBeEnabled();
  await input("Offer DHCP leases").check();
  await expect(apply).toHaveCount(0);
  await preview.click();
  await expect(root.locator(".lan-preview")).toContainText("lab.test");
  await expect(root.locator(".lan-preview")).toContainText("192.0.2.5");
  await expect(root).toContainText("Pool size: 81");
  for (const language of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru") {
      await expect(root.locator(".lan-facts")).toContainText("Подсеть");
      await expect(root.locator(".lan-facts")).toContainText("Диапазон DHCP");
    }
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await root.evaluate((e) => e.scrollIntoView({ block: "start" }));
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        language === "ru" &&
        info.project.name === "chromium" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("lan-ru-" + width + ".png"),
        });
    }
  }
  await page.locator(".locale-control select").selectOption("en");
  await expect(start).toHaveValue("192.0.2.20");
  await expect(mask).toHaveValue("24");
  expect(writes).toHaveLength(0);
  denied = true;
  const rechecked = page.waitForResponse(
    (r) =>
      new URL(r.url()).pathname === base &&
      r.request().method() === "GET" &&
      r.ok(),
  );
  await apply.click();
  await expect(root).toContainText("Preview the change again.");
  await expect(apply).toHaveCount(0);
  await expect(start).toHaveValue("192.0.2.20");
  await rechecked;
  await expect(root.locator(".panel-read[data-read=ready]")).toBeVisible();
  await expect(preview).toBeEnabled();
  fail = true;
  await button("Refresh LAN status").click();
  await expect(root).toContainText("LAN status is unavailable.");
  await expect(preview).toBeDisabled();
  expect(failedReads).toBe(2);
  fail = false;
  await button("Refresh LAN status").click();
  await expect(preview).toBeEnabled();
  denied = false;
  await preview.click();
  await apply.click();
  await expect(root.getByRole("timer")).toBeVisible();
  await expect(button("Confirm LAN settings")).toBeDisabled();
  await expect(root).toContainText("management tunnel");
  await expect(button("Restore previous LAN")).toBeEnabled();
  await button("Restore previous LAN").click();
  await expect(root).toContainText(
    "The router restored the previous LAN settings.",
  );
  await expect(start).toHaveValue("192.0.2.10");
  expect(writes).toEqual([base, base, base + "/rollback"]);
}
