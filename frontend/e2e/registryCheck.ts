import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkRegistry({ page }: { page: Page }, info: TestInfo) {
  const device = {
    zone: "lan",
    mac: "02:00:00:00:00:20",
    device_id: "a".repeat(32),
    name: "Studio",
    comment: "Sample client",
    revision: 2,
    offline_after_minutes: 15,
    presence: "observed",
    first_seen: 1753101010,
    last_seen: 1753101610,
    addresses: [
      {
        ip: "192.0.2.9",
        leased: true,
        reserved: true,
        nud: "REACHABLE",
        confidence: "observed",
        hostname: "screen.example",
      },
    ],
  };
  const other = {
    ...device,
    name: "Office",
    zone: "guest",
    device_id: "b".repeat(32),
    addresses: [],
  };
  let devices = [device, other],
    reads = 0,
    writes = 0;
  await page.route("**/api/**", (route) => {
    const req = route.request();
    if (req.method() !== "GET") {
      writes++;
      return route.abort();
    }
    switch (new URL(req.url()).pathname) {
      case "/api/network/transaction":
        return route.fulfill({
          json: {
            transaction: null,
            server_time: new Date().toISOString(),
            can_confirm: false,
          },
        });
      case "/api/config/operation":
        return route.fulfill({
          json: { stage: "idle", server_time: new Date().toISOString() },
        });
      case "/api/network/firewall/igd":
        return route.fulfill({
          json: {
            state: "offline",
            permissions: null,
            now: new Date().toISOString(),
            grants: [],
          },
        });
      case "/api/network/lan/device-detail":
        return route.fulfill({
          json: {
            device: devices.find((x) => x.zone === "lan"),
            unavailable: [],
            observed_at: null,
            stale: false,
            truncated: false,
            history: null,
          },
        });
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/lan/reservations":
        return route.fulfill({
          json: { zone: "lan", entries: [], managed: true },
        });
      case "/api/network/lan/devices":
        reads++;
        return route.fulfill({
          json: {
            devices,
            unavailable: [],
            observed_at: "2026-01-21T12:00:00Z",
            stale: false,
            truncated: false,
          },
        });
      default:
        return route.fulfill({ status: 404, json: {} });
    }
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/devices");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const pane = page.getByRole("region", {
    name: "Device registry",
    exact: true,
  });
  const row = pane.getByRole("button", { name: "Studio", exact: true });
  const refresh = pane.getByRole("button", { name: "Refresh devices" });
  await expect(row).toBeVisible();
  await row.click();
  const dock = page.locator(".profile-inspector");
  await expect(dock.locator("h2")).toBeFocused();
  await expect(dock).toContainText("DHCP leases");
  await expect(dock).toContainText("LAN neighbors");
  await expect(dock).toContainText("screen.example");
  await expect(dock).toContainText("192.0.2.9");
  await page.locator(".locale-control select").selectOption("ru");
  await page.mouse.move(0, 0);
  for (const [width, height] of [
    [1440, 900],
    [1024, 768],
    [768, 900],
    [320, 760],
    [360, 780],
    [844, 390],
    [390, 844],
  ]) {
    await page.setViewportSize({ width, height });
    await expect(
      page.locator(
        width === 1440
          ? ".work-inspector .profile-inspector"
          : "dialog[open] .profile-inspector",
      ),
    ).toBeVisible();
    await expect
      .poll(() => page.evaluate(measureTargets), { message: String(width) })
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("registry-ru-" + width + ".png"),
      });
  }
  const total = reads;
  await page.goBack();
  await expect(
    page.getByRole("button", { name: "Studio", exact: true }),
  ).toBeFocused();
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.locator(".locale-control select").selectOption("en");
  await row.click();
  await expect(dock).toBeVisible();
  expect(reads).toBe(total);
  devices = [other, device];
  await refresh.click();
  await expect(
    pane.locator(":scope > .lan-neighbors-table tbody button").first(),
  ).toHaveText("Office");
  await expect(dock.locator("h2")).toHaveText("Studio");
  const conflict = {
    ...device,
    addresses: [{ ...device.addresses[0], confidence: "conflict" }],
  };
  devices = [other, conflict];
  await refresh.click();
  await expect(dock).toContainText("Conflicting bindings");
  await expect(
    page
      .locator("#selected-device")
      .getByRole("button", { name: "Add reservation" }),
  ).not.toBeEnabled();
  await expect(
    page
      .locator("#selected-device")
      .getByText("Check access, limits, VPN and rules"),
  ).toHaveCount(0);
  const edit = page.getByRole("button", {
    name: "Edit device profile",
    exact: true,
  });
  await edit.click();
  const note = page.getByLabel("Device comment", { exact: true });
  await note.fill("local draft");
  devices = [other, { ...device, device_id: "c".repeat(32) }];
  await refresh.click();
  await expect(
    pane.locator(":scope > .lan-neighbors-table tbody button").first(),
  ).toHaveText("Office");
  await expect(
    page.getByRole("button", { name: "Save device profile" }),
  ).toBeDisabled();
  await expect(note).toHaveValue("local draft");
  devices = [other];
  await refresh.click();
  await expect(row).toHaveCount(0);
  await expect(dock.getByRole("alert")).toContainText("Cannot confirm");
  await expect(note).toHaveValue("local draft");
  await page.keyboard.press("Control+k");
  await page.locator(".section-search input").fill("internet");
  await page.locator(".section-search input").press("Enter");
  await page.getByRole("button", { name: "Stay on this page" }).click();
  await expect(note).toBeFocused();
  await expect(note).toHaveValue("local draft");
  await dock.getByRole("button", { name: "Cancel" }).click();
  devices = [other, device, { ...device, name: "Copy" }];
  await refresh.click();
  await expect(row).toBeDisabled();
  await expect(edit).toBeDisabled();
  devices = [other, device];
  await refresh.click();
  await expect(row).toBeEnabled();
  await dock.getByRole("button", { name: "Close panel" }).click();
  const query = pane.getByLabel("Search devices");
  await query.fill("screen.example");
  const status = pane.getByRole("combobox", {
    name: "Device presence",
    exact: true,
  });
  await status.selectOption("observed");
  await expect(
    pane.locator(":scope > .lan-neighbors-table tbody tr"),
  ).toHaveCount(1);
  await page.locator('#page-navigation a[href="/monitoring"]').click();
  await expect(query).toHaveCount(0);
  await page.locator('#page-navigation a[href="/devices"]').click();
  await expect(query).toHaveValue("screen.example");
  await expect(status).toHaveValue("observed");
  expect(
    await page.evaluate(() =>
      JSON.stringify([history.state, sessionStorage, localStorage]),
    ),
  ).not.toContain("screen.example");
  expect(writes).toBe(0);
}
