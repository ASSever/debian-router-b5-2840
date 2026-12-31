import { captureBaseline } from "./baseline";
import { expect, type Page, type TestInfo } from "@playwright/test";

const at = "2026-01-21T12:00:00Z";
export function sample(scenario: string) {
  const observed = (state: string, source = "metrics") => ({
    state,
    source,
    at,
    ttl_seconds: 60,
    fresh: state !== "stale",
  });
  const services = ["agent", "api", "monitor", "sing-box"].map((name) => ({
    unit: "debian-router-" + name + ".service",
    state: name === "monitor" && scenario === "service" ? "inactive" : "active",
  }));
  const connected = scenario !== "cable";
  const port = (device: string, carrier = true) => ({
    device,
    carrier,
    speed_mbps: carrier ? 1000 : null,
  });
  const link = (name: string, carrier = true) => ({
    name,
    ...port(name, carrier),
    operational_state: carrier ? "up" : "down",
    addresses: [],
  });
  const rate = (name: string) => ({
    name,
    rx_bytes_per_second: 8192,
    tx_bytes_per_second: 512,
  });
  const ip = { addresses: [], gateways: [], dns: [], default_route: false };
  const unavailable = scenario === "service" || !connected;
  return {
    at,
    version: "lab",
    stale: false,
    ports: {
      wan: port("eth0", connected),
      lan: port("eth1"),
      management: port("wlan0"),
    },
    sources: {
      services: observed("ok"),
      metrics: observed("ok"),
      clients: observed("ok"),
      roles: observed("ok", "roles"),
      wan_link: observed(connected ? "up" : "down", "sysfs"),
      lan_link: observed(scenario === "old" ? "stale" : "up", "sysfs"),
      management_link: observed("up", "sysfs"),
      wan: observed("ok", "profile"),
      dns: observed(
        unavailable ? "stale" : scenario === "dns" ? "failed" : "ok",
        "monitor",
      ),
      internet: observed(
        unavailable ? "stale" : scenario === "dns" ? "failed" : "ok",
        "monitor",
      ),
      vpn: observed("client_active", "wireguard"),
      guard: observed(
        scenario === "blocked" ? "blocked" : "tunnel_only",
        "wireguard",
      ),
      reserve: observed(scenario === "reserve" ? "backup" : "primary", "group"),
    },
    wan: {
      revision: 1,
      physical_device: "eth0",
      physical_carrier: connected,
      protocol: "dhcp",
      state: connected ? "leased" : "link_down",
      ipv4: ip,
      ipv6: ip,
    },
    points: [
      {
        sampled_at: at,
        traffic_available: true,
        interfaces: [rate("eth0"), rate("eth1")],
        clients: [rate("192.0.2.2"), rate("192.0.2.3")],
        lan_prefixes: ["192.0.2.0/24"],
        system: {
          cpu_percent: 2,
          temperature_c: null,
          memory: null,
          disk: null,
          uptime_seconds: 90,
          wan: link("eth0", connected),
          lan: link("eth1"),
          wan_gateway: null,
          wan_dns: null,
          firewall_enabled: true,
          services,
        },
      },
    ],
    chart: [],
  };
}

export async function checkTopology({ page }: { page: Page }, info: TestInfo) {
  let scenario = "normal",
    writes = 0,
    reads = 0;
  await page.route("**/api/auth/session", (r) =>
    r.fulfill({ json: { authenticated: true, must_change_password: false } }),
  );
  await page.route("**/api/network/transaction", (r) =>
    r.fulfill({
      json: {
        server_time: new Date().toISOString(),
        can_confirm: false,
        transaction: null,
      },
    }),
  );
  await page.route("**/api/dashboard/overview", (r) => {
    reads++;
    return r.fulfill({ json: sample(scenario) });
  });
  page.on("request", (r) => {
    if (r.method() !== "GET") writes++;
  });
  const root = page.locator(".overview-observations");
  const notice = root.locator(".topology-notice");
  const marker = root.locator(".topology-access");
  const capture = async (name: string) => {
    if (info.project.name === "chromium")
      await root.screenshot({
        path: info.outputPath("topology-" + name + ".png"),
        animations: "disabled",
      });
  };
  await page.setViewportSize({ width: 1280, height: 850 });
  await page.goto("/");
  await expect(root).toBeVisible();
  await expect(notice).toHaveCount(0);
  await expect(root.locator('[data-observation="wan_link"]')).toContainText(
    "Mbps",
  );
  await expect(root.locator('[data-observation="wan_link"]')).toContainText(
    "B/s",
  );
  expect(reads).toEqual(1);
  await expect(marker).toHaveAttribute("data-marked", "false");
  await marker.locator("button").click();
  await expect(marker).toContainText("operator report");
  await page.locator(".locale-control select").selectOption("ru");
  await expect(marker).toContainText("со слов оператора");
  await capture("normal");
  await captureBaseline(page, info, "overview-ru");
  await marker.locator("button").click();
  await expect(marker).toHaveAttribute("data-marked", "false");
  await page.locator(".locale-control select").selectOption("en");
  for (const [which, reason, href] of [
    ["cable", "eth0", "/internet"],
    ["service", "debian-router-monitor", "/services"],
    ["reserve", "Backup exit active", "/routing"],
    ["blocked", "Kill Switch", "/vpn"],
    ["dns", "name resolution", "/monitoring"],
  ]) {
    scenario = which;
    await page.reload();
    await expect(notice).toContainText(reason);
    const a = notice.locator("a");
    await expect(a).toHaveAttribute("href", href);
    await a.focus();
    await expect(a).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL("https://router.test" + href);
    await page.goBack();
    await expect(notice).toContainText(reason);
  }
  expect(writes).toBe(0);
  for (const lang of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(lang);
    for (const width of [1440, 768, 390, 320]) {
      await page.setViewportSize({ width, height: 844 });
      await expect(notice).toBeVisible();
      expect(
        await root.evaluate((el) =>
          [el, ...el.querySelectorAll("a,button,summary")].every(
            (e) =>
              e.scrollWidth <= e.clientWidth + 1 &&
              e.getBoundingClientRect().right <= innerWidth + 1,
          ),
        ),
      ).toBe(true);
      if (lang === "ru" && width === 390) await capture("dns");
    }
    await page.setViewportSize({ width: 1280, height: 850 });
    await page.evaluate(() =>
      document.documentElement.style.setProperty("zoom", "2"),
    );
    const fix = notice.locator("a");
    await fix.focus();
    await expect(fix).toBeFocused();
    expect(
      await fix.evaluate(
        (e) =>
          e.scrollWidth <= e.clientWidth + 1 &&
          e.getBoundingClientRect().right <= innerWidth,
      ),
    ).toBe(true);
    await page.evaluate(() =>
      document.documentElement.style.removeProperty("zoom"),
    );
  }
  await page.clock.install();
  await page.reload();
  await marker.locator("button").click();
  await expect(marker).toHaveAttribute("data-marked", "true");
  scenario = "old";
  await page.clock.fastForward(31000);
  await expect(marker).toContainText("Connection unconfirmed");
  await expect(marker.locator("button")).toHaveCount(0);
  await expect(marker).toHaveAttribute("data-marked", "false");
  await expect(root.locator('[data-observation="lan_link"]')).toContainText(
    "Stale measurement",
  );
}
