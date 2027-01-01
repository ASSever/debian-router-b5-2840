import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkReservationViews(
  { page }: { page: Page },
  info: TestInfo,
) {
  const mac = "02:00:00:00:00:17",
    ip = "192.0.2.100",
    reserved = "192.0.2.20",
    zone = "lan";
  const time = new Date().toISOString();
  const client = {
    mac,
    zone,
    device_id: "1".repeat(32),
    name: "Studio",
    comment: "",
    revision: 0,
    offline_after_minutes: 15,
    presence: "observed",
    addresses: [{ ip, leased: true, confidence: "observed" }],
  };
  const snap = {
    observed_at: time,
    unavailable: [],
    stale: false,
    truncated: false,
  };
  let reads = 0,
    writes = 0;
  await page.route("**/api/**", (route) => {
    const req = route.request();
    if (req.method() !== "GET") {
      writes++;
      return route.abort();
    }
    const path = new URL(req.url()).pathname;
    if (path === "/api/network/lan/reservations") reads++;
    const fixtures: Record<string, unknown> = {
      "/api/auth/session": { authenticated: true, must_change_password: false },
      "/api/network/transaction": {
        transaction: null,
        server_time: time,
        can_confirm: false,
      },
      "/api/config/operation": { stage: "idle", server_time: time },
      "/api/network/firewall/igd": {
        state: "offline",
        permissions: null,
        now: time,
        grants: [],
      },
      "/api/network/lan/reservations": {
        zone,
        managed: true,
        entries: [{ mac, address: reserved }],
      },
      "/api/network/lan/devices": { ...snap, devices: [client] },
      "/api/network/lan/device-detail": {
        ...snap,
        device: client,
        history: null,
      },
      "/api/network/lan/leases": {
        observed_at: time,
        source_updated_at: time,
        skipped_rows: 0,
        entries: [
          {
            mac,
            address: ip,
            hostname: "Studio",
            expires_at: Math.round(Date.now() / 1000) + 3600,
          },
        ],
      },
      "/api/network/lan/neighbors": {
        interface: zone,
        observed_at: time,
        truncated: false,
        entries: [],
      },
    };
    return route.fulfill({ json: fixtures[path] ?? {} });
  });
  await page.goto("/devices");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const sources = page.locator(".device-sources"),
    row = page.locator("#device-leases tbody tr");
  await expect(row).toContainText(ip);
  await expect(row).toContainText(reserved);
  const original = reads;
  expect(original).toBe(1);
  const inspect = page
    .locator("#device-registry")
    .getByRole("button", { name: "Studio", exact: true });
  const table = page.locator("#device-reservations");
  const edit = table.getByRole("button", { name: "Edit " + mac, exact: true });
  const find = page.locator("#device-registry input[type=search]");
  for (const width of [1440, 1024, 768, 844, 320, 360, 390]) {
    await page.setViewportSize({
      width,
      height: width === 844 ? 390 : width === 1440 ? 900 : 844,
    });
    for (const key of ["registry", "leases", "neighbors", "reservations"]) {
      await sources.locator("[aria-controls=device-" + key + "]").click();
      await expect(page.locator("#device-" + key)).toBeFocused();
    }
    expect(await page.evaluate(measureTargets)).toMatchObject({
      small: 0,
      covered: 0,
      overlaps: 0,
      excess: 0,
    });
    await row.locator(".find-client").click();
    await expect(find).toBeFocused();
    await expect(find).toHaveValue(mac);
    await find.clear();
    await table.locator(".find-client").click();
    await expect(find).toHaveValue(mac);
    if (width === 1440 || width === 390) {
      await inspect.click();
      await page.locator("[data-client-section=client-reservation]").click();
      const card = page.locator("#client-reservation");
      await expect(card).toBeFocused();
      await expect(card).toContainText(reserved);
      await card.getByRole("button", { name: "Edit reservation" }).click();
      await expect(card.getByRole("combobox")).toHaveValue(ip);
      await expect(card.getByLabel("Reserved IPv4 address")).toHaveValue(
        reserved,
      );
      expect(await page.evaluate(measureTargets)).toMatchObject({
        small: 0,
        covered: 0,
        overlaps: 0,
        excess: 0,
      });
      await page.locator(".locale-control select").selectOption("ru");
      if (info.project.name === "chromium")
        await page.screenshot({
          path: info.outputPath("dhcp-ru-" + width + ".png"),
        });
      await page.locator(".locale-control select").selectOption("en");
      await card.getByRole("button", { name: "Cancel" }).click();
      if (width === 1440)
        await page
          .locator(".profile-inspector")
          .getByText("Close panel")
          .click();
      if (width === 390)
        await table.getByRole("button", { name: "Actions for " + mac }).click();
      await edit.click();
      await expect(table.getByLabel("Reserved IPv4 address")).toHaveValue(
        reserved,
      );
      await table.getByRole("button", { name: "Cancel edit" }).click();
    }
  }
  expect(writes).toBe(0);
  expect(reads).toBe(original);
}
