import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkWanProfiles(
  { page }: { page: Page },
  info: TestInfo,
) {
  let revision = 7,
    fail = false,
    malformed = false,
    reads = 0;
  const writes: string[] = [];
  const profilePath = "/api/network/wan/profile";
  const staticAddress = "198.51.100.11/24";
  const ip = { addresses: [], gateways: [], dns: [], default_route: false };
  const desired = {
    revision: 12,
    version: 1,
    wan: {
      mode: "static",
      static: {
        address: staticAddress,
        gateway: "198.51.100.1",
        dns: ["198.51.100.2"],
      },
    },
  };
  await page.route("**/api/**", (route) => {
    const request = route.request(),
      path = new URL(request.url()).pathname;
    if (request.method() !== "GET") writes.push(path);
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/network/transaction")
      return route.fulfill({
        json: {
          transaction: null,
          server_time: new Date().toISOString(),
          can_confirm: false,
        },
      });
    if (path === profilePath) {
      reads++;
      if (fail)
        return route.fulfill({
          status: 503,
          json: { error: "wan_profile_unavailable" },
        });
      return route.fulfill({
        json: {
          revision,
          protocol: "dhcp",
          state: "leased",
          physical_device: "wan0",
          effective_device: "wan0",
          physical_carrier: true,
          ipv4_source: "dhcp",
          dns_source: "auto",
          can_switch_ipv4: true,
          ipv4: {
            addresses: ["192.0.2.9/24"],
            gateways: ["192.0.2.1"],
            dns: ["192.0.2.1"],
            default_route: true,
          },
          ipv6: ip,
          dhcp_provider: {
            hostname: "test-client",
            dns: malformed ? {} : [],
            route_metric: 5000,
          },
          dhcp_lease: { server: "192.0.2.2", remaining_seconds: 3600 },
        },
      });
    }
    if (path === "/api/config/desired") {
      if (request.method() === "PUT") {
        expect(request.headers()["if-match"]).toBe('"draft-12"');
        return route.fulfill({
          status: 412,
          json: { error: "revision_conflict" },
        });
      }
      return route.fulfill({ json: desired, headers: { ETag: '"draft-12"' } });
    }
    if (path === "/api/network/wan/dhcp/release") {
      expect(request.postDataJSON()).toEqual({ revision, confirmed: true });
      return route.abort("connectionreset");
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/internet");
  const surface = page.locator(".wan-profiles"),
    live = surface.locator(".wan-current"),
    saved = surface.locator(".wan-draft"),
    provider = surface.locator(".wan-provider");
  const hostname = provider.getByLabel("DHCP hostname"),
    address = surface.getByLabel("IPv4 address / prefix");
  const read = live.getByRole("button", { name: "Refresh WAN profile" });
  await expect(live).toContainText("192.0.2.9/24");
  await expect(saved).toContainText(staticAddress);
  await expect(address).toHaveValue(staticAddress);
  for (const language of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(language);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        language === "ru" &&
        info.project.name === "chromium" &&
        [390, 1440].includes(width)
      ) {
        await live.evaluate((e) => e.scrollIntoView({ block: "start" }));
        await page.screenshot({
          path: info.outputPath("wan-ru-" + width + ".png"),
        });
      }
    }
  }
  await page.locator(".locale-control select").selectOption("en");
  await hostname.fill("keep-me");
  await address.fill("198.51.100.14/24");
  await live
    .getByRole("button", { name: "Disconnect WAN temporarily" })
    .click();
  const confirm = live.getByRole("button", {
    name: "Confirm temporary disconnect",
  });
  await expect(confirm).toBeVisible();
  fail = true;
  await read.click();
  await expect(live.getByRole("alert")).toBeVisible();
  await expect(hostname).toHaveValue("keep-me");
  await expect(hostname).toBeDisabled();
  await expect(confirm).toHaveCount(0);
  await expect(address).toHaveValue("198.51.100.14/24");
  fail = false;
  malformed = true;
  const failed = page.waitForResponse(
    (r) => r.url().endsWith(profilePath) && r.ok(),
  );
  await read.click();
  await failed;
  await expect(live.getByRole("alert")).toBeVisible();
  malformed = false;
  await read.click();
  await expect(hostname).toBeEnabled();
  await expect(hostname).toHaveValue("keep-me");
  revision++;
  await read.click();
  await expect(live).toContainText("DHCP lease acquired");
  await expect(hostname).toBeDisabled();
  await expect(
    surface
      .getByRole("region", { name: "Static IPv4 settings" })
      .getByRole("button", {
        name: "Apply Static IPv4 temporarily",
        exact: true,
      }),
  ).toBeDisabled();
  await provider
    .getByRole("button", { name: "Discard provider edits" })
    .click();
  await expect(hostname).toHaveValue("test-client");
  await surface.getByRole("button", { name: "Discard address edits" }).click();
  await expect(address).toHaveValue(staticAddress);
  expect(writes).toEqual([]);
  await address.fill("198.51.100.24/24");
  await surface.getByRole("button", { name: "Save Static IPv4 draft" }).click();
  await saved
    .getByRole("button", { name: "Read saved WAN settings again" })
    .click();
  await expect(saved).toContainText(staticAddress);
  await expect(address).toHaveValue("198.51.100.24/24");
  await surface.getByRole("button", { name: "Discard address edits" }).click();
  await live
    .getByRole("button", { name: "Disconnect WAN temporarily" })
    .click();
  await confirm.click();
  await expect(live.getByRole("alert")).toContainText("result is unknown");
  await expect(hostname).toBeEnabled();
  await page.clock.install();
  const setHidden = async (value: boolean) =>
    page.evaluate((h) => {
      Object.defineProperty(document, "hidden", {
        configurable: true,
        value: h,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    }, value);
  await setHidden(true);
  const last = reads;
  await page.clock.fastForward(25000);
  expect(reads).toBe(last);
  await setHidden(false);
  await expect.poll(() => reads).toBe(last + 1);
  await expect(live).toContainText("192.0.2.9/24");
  expect(writes).toEqual([
    "/api/config/desired",
    "/api/network/wan/dhcp/release",
  ]);
}
