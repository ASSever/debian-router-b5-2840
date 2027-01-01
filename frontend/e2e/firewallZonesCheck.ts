import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkFirewallZones(
  { page }: { page: Page },
  info: TestInfo,
) {
  page.setDefaultTimeout(7500);
  const path = "/api/network/firewall",
    id = "a".repeat(32);
  const zones = [
    {
      name: "management",
      interfaces: ["control"],
      input: "allow",
      forward: "deny",
    },
    {
      name: "wan",
      interfaces: ["fiber0", "wan-vlan", "wan-pppoe"],
      input: "services",
      forward: "reply_or_dnat",
    },
    {
      name: "lan",
      interfaces: ["br-router-lan"],
      input: "allow",
      forward: "wan",
    },
    {
      name: "vlan-4094",
      interfaces: ["router-lan.4094"],
      role: "guest",
      input: "dhcp_dns",
      forward: "wan_only",
    },
    {
      name: "unknown",
      interfaces: [],
      input: "local_policy",
      forward: "local_policy",
    },
  ];
  let enabled = true,
    revision = 1,
    wan = "fiber0",
    pending = false,
    other = false,
    fault = "",
    routeReads = 0;
  const writes: string[] = [];
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      url = new URL(r.url()).pathname;
    const ok = (json: unknown, status = 200) => route.fulfill({ json, status });
    const deadline = new Date(Date.now() + 110000).toISOString();
    if (r.method() !== "GET") writes.push(r.method() + " " + url);
    if (url === "/api/auth/session")
      return ok({ authenticated: true, must_change_password: false });
    if (url === "/api/network/transaction")
      return ok({
        transaction:
          pending || other
            ? {
                kind: other ? "lan" : "firewall",
                stage: "pending",
                deadline,
                id,
              }
            : null,
        can_confirm: false,
        server_time: new Date().toISOString(),
      });
    if (url === path && r.method() === "GET") {
      if (fault === "refresh") return ok({}, 503);
      return ok({
        enabled,
        wan,
        zone_revision: revision,
        zones_active: enabled && revision === 1 && fault !== "inactive",
        zones: enabled ? zones : undefined,
        pending: pending
          ? { transaction_id: id, expires_at: deadline }
          : undefined,
      });
    }
    if (url === path + "/rules")
      return ok({
        rules: { revision: "a".repeat(64), forwards: [], allow: [], block: [] },
        counters: null,
      });
    if (url === "/api/network/routing") {
      routeReads++;
      if (fault === "routes") return ok({ observed_routes: null });
      return ok({
        observed_routes: [
          {
            table: "24224",
            family: "IPv4",
            type: "unicast",
            metric: 10,
            destination: "default",
            gateway: "192.0.2.1",
            device: "fiber0",
          },
          {
            table: "local",
            family: "IPv4",
            type: "unicast",
            metric: 0,
            destination: "192.0.2.88",
          },
          {
            table: "main",
            family: "IPv6",
            type: "unicast",
            metric: 200,
            destination: "default",
            gateway: "2001:db8:2000:abcd:200:1111:1234:5678",
            device: "control",
          },
        ],
        routes_truncated: true,
      });
    }
    if (url === path + "/zones") {
      expect(r.postDataJSON()).toEqual({ zone_revision: 0 });
      if (fault === "conflict")
        return ok({ error: "firewall_zone_revision_conflict" }, 409);
      revision = 1;
      pending = true;
      return route.abort();
    }
    if (url === path + "/rollback") {
      expect(r.postDataJSON()).toEqual({ transaction_id: id });
      revision = 0;
      pending = false;
      return ok({ status: "rolled_back" });
    }
    return ok({}, 404);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/firewall");
  const area = page.locator("#firewall-review");
  const btn = (name: string) => area.getByRole("button", { name, exact: true });
  const refresh = async () => {
    await btn("Refresh firewall status").click();
    await expect(area.locator("[data-read]").first()).toHaveAttribute(
      "data-read",
      "ready",
    );
  };
  const zonesList = area.locator(".zone-matrix");
  await expect(zonesList.locator("li")).toHaveCount(5);
  await expect(area).toContainText("Zone set detected in nftables");
  await expect(zonesList).toContainText("Forwarding blocked");
  await expect(zonesList).toContainText("No management.");
  await expect(zonesList).toContainText("Guest VLAN");
  expect(routeReads).toBe(0);
  fault = "routes";
  const show = btn("Show client routes");
  await show.focus();
  await page.keyboard.press("Enter");
  const routes = area.locator(".zone-routes");
  await expect(routes.getByRole("alert")).toBeVisible();
  fault = "";
  await btn("Refresh client routes").click();
  await expect(routes).toContainText("192.0.2.1");
  await expect(routes).not.toContainText("192.0.2.88");
  await expect(routes).toContainText("truncated");
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru")
      await expect(zonesList).toContainText("Пересылка запрещена");
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      for (const [part, target] of [
        ["zones", area],
        ["routes", routes],
      ] as const) {
        await target.evaluate((e) => e.scrollIntoView({ block: "start" }));
        await expect
          .poll(() => page.evaluate(measureTargets))
          .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
        if (
          info.project.name === "chromium" &&
          language === "ru" &&
          [390, 1440].includes(width)
        )
          await page.screenshot({
            path: info.outputPath("firewall-" + part + "-" + width + ".png"),
          });
      }
    }
  }
  expect(routeReads).toBe(2);
  await btn("Hide client routes").click();
  await expect(show).toBeFocused();
  await expect(routes).toHaveCount(0);
  fault = "inactive";
  await refresh();
  await expect(area).toContainText("Zone defaults are not confirmed");
  await expect(area).not.toContainText("Zone set detected in nftables");
  fault = "";
  enabled = false;
  revision = 0;
  wan = "";
  await refresh();
  const apply = btn("Apply firewall and NAT temporarily");
  await expect(apply).toBeDisabled();
  await expect(area).toContainText("No WAN route selected");
  wan = "fiber0";
  other = true;
  await page.evaluate(() => window.dispatchEvent(new Event("online")));
  await expect(page.locator("#network-transaction")).toContainText(
    "LAN settings",
  );
  await refresh();
  await expect(apply).toBeDisabled();
  other = false;
  enabled = true;
  await page.evaluate(() => window.dispatchEvent(new Event("online")));
  await refresh();
  const migrate = btn("Apply firewall zones temporarily");
  await expect(migrate).toBeEnabled();
  expect(writes).toEqual([]);
  fault = "conflict";
  await migrate.click();
  await expect(area).toContainText(
    "Refresh the firewall status and try again.",
  );
  await expect(migrate).toBeDisabled();
  await refresh();
  await expect(migrate).toBeEnabled();
  expect(writes).toEqual(["POST " + path + "/zones"]);
  fault = "";
  await migrate.click();
  const confirm = btn("Confirm firewall"),
    undo = btn("Restore previous firewall");
  await expect(confirm).toBeEnabled();
  await expect(area.getByRole("timer")).toBeVisible();
  await expect(area).toContainText("Temporary settings");
  await expect(routes).toHaveCount(0);
  fault = "refresh";
  await btn("Refresh firewall status").click();
  await expect(area.locator('[data-read="stale"]')).toBeVisible();
  await expect(confirm).toBeDisabled();
  await expect(undo).toBeEnabled();
  fault = "";
  await refresh();
  await expect(confirm).toBeEnabled();
  await undo.click();
  await expect(migrate).toBeEnabled();
  await expect(confirm).toHaveCount(0);
  expect(writes).toEqual([
    "POST " + path + "/zones",
    "POST " + path + "/zones",
    "POST " + path + "/rollback",
  ]);
  expect(routeReads).toBe(2);
}
