import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkStrip({ page }: { page: Page }, info: TestInfo) {
  const writes: string[] = [];
  let kind = "static-wan",
    stage = "pending",
    id = "a".repeat(32);
  let stageFile = "idle",
    fileId = "b".repeat(32);
  let lose = false,
    allow = false;
  const deadline = Date.now() + 112000;
  await page.route("**/api/**", (route) => {
    const request = route.request(),
      path = new URL(request.url()).pathname;
    if (request.method() !== "GET") {
      writes.push(path);
      return route.abort();
    }
    const now = new Date().toISOString();
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/config/operation") {
      if (lose) return route.fulfill({ status: 503, json: {} });
      return route.fulfill({
        json: {
          stage: stageFile,
          server_time: now,
          verified: false,
          panel: "https://router.home.arpa:8443/",
          ...(stageFile === "idle"
            ? {}
            : {
                id: fileId,
                revision: "32",
                gateway: "192.0.2.1",
                previous_gateway: "192.0.2.1",
                deadline: new Date(deadline).toISOString(),
              }),
        },
      });
    }
    if (path === "/api/network/transaction") {
      if (lose) return route.fulfill({ status: 503, json: {} });
      return route.fulfill({
        json: {
          transaction: kind
            ? { kind, stage, id, deadline: new Date(deadline).toISOString() }
            : null,
          can_confirm: allow,
          server_time: now,
        },
      });
    }
    if (path === "/api/network/firewall")
      return route.fulfill({
        json: { enabled: true, pending: { transaction_id: id } },
      });
    return route.fulfill({ status: 404, json: {} });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/containers");
  await page.getByLabel("Panel layout").selectOption("workstation");
  const banner = page.locator("#network-transaction");
  const pin = page.locator(".operation-strip");
  const net = pin.locator("[data-review=network]");
  const file = pin.locator("[data-review=file]");
  const time = banner.getByRole("timer");
  await expect(time).toBeVisible();
  await page.locator("main").evaluate((el) => {
    el.scrollTop = el.scrollHeight;
  });
  await expect(net).toBeInViewport({ timeout: 1800 });
  const confirm = banner.getByRole("button", { name: "Confirm settings" });
  const refresh = async () =>
    page.evaluate(() => document.dispatchEvent(new Event("resume")));
  await expect(confirm).toBeDisabled();
  await net.click();
  await expect(banner).toBeFocused();
  const fileBanner = page.locator(".pending-banner.file-operation");
  const clocks = async () =>
    expect
      .poll(() =>
        page.evaluate(() => {
          const pair = (a: string, b: string) => {
            const time = document.querySelector(a)?.textContent;
            return (
              !!time && document.querySelector(b)?.textContent?.includes(time)
            );
          };
          return (
            pair(
              "#network-transaction [role=timer]",
              "[data-review=network]",
            ) && pair(".file-operation [role=timer]", "[data-review=file]")
          );
        }),
      )
      .toBe(true);
  stageFile = "waiting";
  await refresh();
  await clocks();
  await expect(
    fileBanner.getByRole("button", { name: "Confirm file settings" }),
  ).toBeDisabled();
  await file.click();
  await expect(fileBanner).toBeFocused();
  for (const [width, height] of [
    [1440, 900],
    [1024, 768],
    [768, 900],
    [320, 760],
    [360, 780],
    [390, 844],
    [844, 390],
  ]) {
    await page.setViewportSize({ width, height });
    await page.locator("main").evaluate((el) => {
      el.scrollTop = el.scrollHeight;
    });
    await expect(net).toBeInViewport();
    await expect(file).toBeInViewport();
    expect(await page.evaluate(measureTargets), String(width)).toMatchObject({
      small: 0,
      covered: 0,
      overlaps: 0,
      excess: 0,
    });
  }
  await page.setViewportSize({ width: 390, height: 844 });
  const menu = page.locator(".navigation-toggle");
  await menu.click();
  await page
    .locator("dialog[open]")
    .getByText("Settings file operation", { exact: true })
    .click();
  await expect(fileBanner).toBeFocused();
  await fileBanner
    .locator("input[type=password]")
    .fill("discard-with-previous-id");
  fileId = "c".repeat(32);
  await refresh();
  await expect(fileBanner.locator("input[type=password]")).toHaveValue("");
  await expect(pin).not.toContainText(fileId);
  lose = true;
  await refresh();
  await expect(net).toContainText("Check status");
  await expect(file).toContainText("Check status");
  await expect(confirm).toBeDisabled();
  await expect(
    fileBanner.getByRole("button", { name: "Cancel and restore settings" }),
  ).toBeDisabled();
  lose = false;
  allow = true;
  await refresh();
  await clocks();
  await expect(confirm).toBeEnabled();
  await confirm.evaluate((el) => {
    const real = Date.now;
    Date.now = () => real() + 3600000;
    (el as HTMLButtonElement).click();
  });
  await clocks();
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", {
      configurable: true,
      value: true,
    });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(confirm).toBeDisabled();
  await expect(
    fileBanner.getByRole("button", { name: "Cancel and restore settings" }),
  ).toBeDisabled();
  await page.evaluate(() => {
    Reflect.deleteProperty(document, "hidden");
    document.dispatchEvent(new Event("visibilitychange"));
    document.dispatchEvent(new Event("resume"));
  });
  await clocks();
  expect(writes).toEqual([]);
  allow = false;
  stageFile = "rolled-back";
  id = "e".repeat(32);
  await refresh();
  await expect(file).toHaveCount(0);
  await expect(confirm).toBeDisabled();
  await page.reload();
  await expect(net).toBeVisible();
  await page.locator(".locale-control select").selectOption("ru");
  for (const [width, height] of [
    [390, 844],
    [1440, 900],
  ]) {
    await page.setViewportSize({ width, height });
    await net.click();
    await expect(banner).toBeFocused();
    if (info.project.name === "chromium")
      await page.screenshot({
        path: info.outputPath("operation-ru-" + width + ".png"),
      });
  }
  await page.locator(".locale-control select").selectOption("en");
  for (const [type, label, path, area] of [
    ["lan", "LAN settings", "lan", "lan-review"],
    ["firewall-rules", "Firewall rules", "firewall", "firewall-review"],
    ["routing", "Routing", "routing", "firewall-review"],
  ]) {
    kind = type;
    id = String(type.length % 10).repeat(32);
    await refresh();
    await expect(net).toContainText(label);
    await net.click();
    await expect(page).toHaveURL(new RegExp("/" + path + "$"));
    await expect(
      page.locator("#" + area + ":focus, #" + area + " .pending-banner:focus"),
    ).toHaveCount(1);
    await expect(
      banner.getByRole("button", { name: "Confirm settings" }),
    ).toHaveCount(0);
  }
  kind = "lan-dns";
  id = "f".repeat(32);
  await refresh();
  await expect(net).toContainText("LAN DNS");
  await net.click();
  await expect(banner).toBeFocused();
  await expect(banner).toContainText(
    "checks and confirms LAN DNS automatically",
  );
  await expect(banner.getByRole("button")).toHaveCount(0);
  await expect(page).toHaveURL(/\/routing$/);
  id = "1".repeat(32);
  kind = "wan-dhcp-release";
  await refresh();
  await expect(net).toContainText("WAN DHCP disconnect");
  await net.click();
  await expect(banner).toBeFocused();
  await expect(banner.getByRole("button")).toHaveCount(0);
  stage = "rolled-back";
  await refresh();
  await expect(pin).toHaveCount(0);
  await expect(banner).toContainText("The router enabled WAN DHCP again.");
  expect(writes).toEqual([]);
}
