import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkRoutingPage(
  { page }: { page: Page },
  info: TestInfo,
) {
  page.setDefaultTimeout(7500);
  const routePath = "/api/network/routing",
    firewall = "/api/network/firewall",
    id = "4".repeat(32);
  const port = { device: "enp9s0", device_id: "port-" + "f".repeat(32) };
  const ipv4 = {
    family: "IPv4",
    destination: "203.0.113.0/24",
    gateway: "192.0.2.1",
    interface: "ethernet",
    device: "enp1s0",
    table: "24224",
    metric: 26,
    protocol: "static",
    scope: "global",
    type: "unicast",
  };
  const ipv6 = {
    ...ipv4,
    family: "IPv6",
    destination: "2001:db8:64:1::/64",
    gateway: "2001:db8:64:2::1",
    table: "24226",
  };
  const writes: string[] = [];
  let revision = "a".repeat(64),
    fault = "",
    pending = false,
    reads = 0;
  const deadline = new Date(Date.now() + 240000).toISOString();
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      url = new URL(r.url());
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (r.method() !== "GET") writes.push(r.method() + " " + url.pathname);
    if (url.pathname === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (url.pathname === "/api/network/transaction")
      return reply({
        transaction: pending
          ? { kind: "routing", id, deadline, stage: "pending" }
          : null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (url.pathname === firewall)
      return reply({
        enabled: true,
        wan: "uplink",
        pending: pending
          ? { transaction_id: id, expires_at: deadline }
          : undefined,
      });
    if (url.pathname === firewall + "/rollback") {
      expect(r.postDataJSON()).toEqual({ transaction_id: id });
      pending = false;
      fault = "";
      return reply({ status: "rolled_back" });
    }
    if (url.pathname !== routePath) return reply({}, 404);
    if (r.method() === "PUT") {
      expect(r.postDataJSON().revision).toBe(revision);
      if (fault === "conflict") {
        revision = "b".repeat(64);
        return reply({ error: "routing_revision_conflict" }, 409);
      }
      pending = true;
      fault = "read";
      return route.abort();
    }
    reads++;
    if (fault === "read") return reply({}, 503);
    return reply({
      revision,
      ipv6_active: false,
      observed_routes: [ipv4, ipv6],
      lookup: url.search ? ipv4 : undefined,
      backup_ports: pending ? [] : [port],
      backup_status: pending
        ? {
            active: "primary",
            primary: "ok",
            secondary: fault === "bad" ? "dns" : "ok",
            recovery: 3,
          }
        : undefined,
      config: {
        routes: [],
        ipv6: null,
        backup_wan: pending
          ? { ...port, address: "198.51.100.2/24", gateway: "198.51.100.1" }
          : undefined,
      },
    });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/routing");
  const area = page.locator(".routing-workspace");
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const table = area.locator("#kernel-table");
  await button("Table and lookup").focus();
  await page.keyboard.press("Enter");
  await expect(table.locator("summary")).toBeFocused();
  const count = reads;
  await area.getByLabel("Address family").selectOption("IPv6");
  await expect(table.locator("tbody tr")).toHaveCount(1);
  await expect(table).toContainText(ipv6.destination);
  await area.getByLabel("Filter routes").fill("missing");
  await expect(table).toContainText("No matching routes.");
  await area.getByLabel("Filter routes").clear();
  await area.getByLabel("Address family").selectOption("");
  await button("Add static route").click();
  const value = (name: string) => area.getByLabel(name, { exact: true });
  await value("Metric").fill("11");
  await value("Destination prefix").fill(ipv4.destination);
  await value("Next hop").fill(ipv4.gateway);
  const submit = button("Apply routing temporarily");
  await expect(submit).toBeDisabled();
  await expect(area.getByRole("alert")).toContainText("reserved metric");
  await value("Metric").fill("47");
  await expect(submit).toBeEnabled();
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru")
      await expect(table).toContainText("Показано маршрутов · 2 из 2");
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await table.evaluate((e) =>
        e.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        language === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("routing-" + width + ".png"),
        });
    }
  }
  expect(reads).toBe(count);
  expect(writes).toEqual([]);
  await value("LAN client IP").fill("192.0.2.10");
  await value("Destination IP").fill("203.0.113.1");
  await button("Look up route").click();
  const lookup = table.locator("[aria-live] .routing-table");
  await expect(lookup).toBeVisible();
  await button("Refresh routing data").click();
  await expect(lookup).toHaveCount(0);
  await expect(value("Metric")).toHaveValue("47");
  fault = "conflict";
  await submit.click();
  await expect(submit).toBeDisabled();
  await expect(area.getByText(/Server revision/)).toContainText("b".repeat(64));
  await expect(value("Metric")).toHaveValue("47");
  await button("Discard draft and reload routing").click();
  await expect(value("Metric")).toHaveCount(0);
  await area
    .getByRole("combobox", { name: "Spare Ethernet port", exact: true })
    .selectOption(port.device);
  await value("Backup IPv4 address / prefix").fill("198.51.100.2/24");
  await value("Backup gateway and DNS server").fill("198.51.100.1");
  fault = "lost";
  await submit.click();
  const confirm = button("Confirm firewall"),
    rollback = button("Restore previous firewall");
  await expect(rollback).toBeEnabled();
  await expect(confirm).toBeDisabled();
  fault = "bad";
  await button("Refresh routing data").click();
  await expect(area).toContainText("DNS check failed");
  await expect(confirm).toBeDisabled();
  fault = "";
  await button("Refresh WAN paths").click();
  await expect(confirm).toBeEnabled();
  await page.goto("/firewall");
  await expect(confirm).toBeEnabled();
  await expect(submit).toBeDisabled();
  fault = "read";
  await button("Refresh routing data").click();
  await expect(area.getByRole("alert")).toBeVisible();
  await expect(confirm).toBeDisabled();
  await rollback.click();
  await expect(rollback).toHaveCount(0);
  expect(writes).toEqual([
    "PUT " + routePath,
    "PUT " + routePath,
    "POST " + firewall + "/rollback",
  ]);
}
