import { expect, type Page } from "@playwright/test";
import { mobileCases, registeredPages, requireCoverage } from "./mobileMatrix";
import { measureTargets } from "./touchAudit";

export async function edgeTargets({ page }: { page: Page }) {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.setContent(
    '<!doctype html><button style="position:fixed;left:100px;top:777px;width:120px;height:45px">Action</button>',
  );
  expect((await page.evaluate(measureTargets)).covered).toBe(0);
  await page.evaluate(() => {
    const cover = document.createElement("div");
    cover.style.cssText = "position:fixed;inset:auto 0 0;height:4px;z-index:5";
    document.body.append(cover);
  });
  expect((await page.evaluate(measureTargets)).covered).toBe(1);

  await page.setContent(
    '<!doctype html><div data-desk><main class="main-content" style="height:240px;overflow:auto"><div style="height:270px"></div><button style="width:125px;height:44px">Later row</button></main><footer style="height:100px">Status</footer></div>',
  );
  expect((await page.evaluate(measureTargets)).covered).toBe(0);
  expect(await page.locator("main").evaluate((el) => el.scrollTop)).toBe(0);
  await page.locator("main").evaluate((el) => (el.style.overflow = "clip"));
  expect((await page.evaluate(measureTargets)).covered).toBe(1);
}

export async function unavailablePages({ page }: { page: Page }) {
  const writes: string[] = [];
  const seen = new Set<string>();
  await page.route("**/api/**", (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (req.method() !== "GET") writes.push(path);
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
    seen.add(new URL(page.url()).pathname);
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  await page.goto("/");
  const registry = await registeredPages(page);
  expect(() =>
    requireCoverage([...registry.map((r) => r.path), "/missing-mobile-case"]),
  ).toThrow("Missing mobile scenario: /missing-mobile-case");
  const paths = registry.map((row) => row.path);
  expect(() =>
    requireCoverage(paths, {
      ...mobileCases,
      "/devices": { ...mobileCases["/devices"], action: "" },
    }),
  ).toThrow("Missing panel or action: /devices");
  for (const lang of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(lang);
    await expect(page.locator("html")).toHaveAttribute("lang", lang);
    for (const { path } of registry) {
      seen.clear();
      const toggle = page.locator(".navigation-toggle");
      if (
        (await toggle.isVisible()) &&
        (await toggle.getAttribute("aria-expanded")) === "false"
      )
        await toggle.tap();
      const link = page.locator('#page-navigation a[href="' + path + '"]');
      if (page.viewportSize()!.width < 800) await link.tap();
      else await link.press("Enter");
      await expect(page).toHaveURL(new URL(path, page.url()).href);
      await expect(page.locator(mobileCases[path].panel).first()).toBeVisible();
      if (path === "/") await page.reload();
      if (path === "/vpn") await page.locator(mobileCases[path].action).tap();
      await expect
        .poll(() => seen.has(path), { message: lang + " " + path + " 503" })
        .toBe(true);
      await expect(page.locator("html")).toHaveAttribute("lang", lang);
      for (const width of lang === "en" ? [320, 768, 1440] : [1440, 768, 320]) {
        await page.setViewportSize({ width, height: 800 });
        // Let the resize event and the resulting layout reach the screen.
        await page.evaluate(
          () =>
            new Promise<void>((done) =>
              requestAnimationFrame(() => requestAnimationFrame(() => done())),
            ),
        );
        const report = await page.evaluate(measureTargets);
        expect(
          report,
          `${lang} ${path} 503 ${width} ${report.examples.join(", ")}`,
        ).toMatchObject({
          small: 0,
          overlaps: 0,
          covered: 0,
          excess: 0,
        });
        const clipped = await page
          .locator('main [role="alert"]:visible')
          .evaluateAll(
            (nodes) =>
              nodes.filter(
                (el) =>
                  el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1,
              ).length,
          );
        expect(clipped).toBe(0);
      }
    }
  }
  expect(writes).toEqual([]);
}

export async function mobileForms({ page }: { page: Page }) {
  const writes: string[] = [];
  let empty = true;
  const long = "LongClient".repeat(6);
  const ip = "2001:0db8:ffff:ffff:ffff:ffff:ffff:fffe";
  await page.route("**/api/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    if (route.request().method() !== "GET") writes.push(path);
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
    if (path === "/api/network/lan/reservations")
      return route.fulfill({
        json: { managed: true, zone: "lan", entries: [] },
      });
    if (path === "/api/network/lan/devices") {
      const devices = [1, 2].map((n) => ({
        name: long + n,
        zone: "lan",
        mac: "02:00:00:00:00:0" + n,
        revision: 1,
        offline_after_minutes: 15,
        comment: "",
        presence: "observed",
        addresses:
          n === 1
            ? [
                {
                  ip,
                  leased: false,
                  reserved: false,
                  confidence: "observed",
                  nud: "reachable",
                },
              ]
            : [],
      }));
      return route.fulfill({
        json: {
          observed_at: null,
          unavailable: [],
          devices: empty ? [] : devices,
        },
      });
    }
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto("/devices");
  await expect(page.getByText("No matching devices.")).toBeVisible();
  empty = false;
  await page.getByRole("button", { name: "Refresh devices" }).tap();
  const first = page.getByRole("button", { name: long + "1" });
  const second = page.getByRole("button", { name: long + "2" });
  await expect(second).toBeVisible();
  const cell = page.getByRole("cell", { name: ip });
  await expect(cell).toHaveAttribute("data-label", "IP address");
  expect(
    await cell.evaluate(
      (el) =>
        el.scrollWidth <= el.clientWidth &&
        getComputedStyle(el, "::before").content.includes("IP address"),
    ),
  ).toBe(true);
  const a = await first.boundingBox(),
    b = await second.boundingBox();
  expect(a!.y + a!.height).toBeLessThanOrEqual(b!.y);
  expect(await page.evaluate(measureTargets)).toMatchObject({
    small: 0,
    overlaps: 0,
    excess: 0,
  });
  await first.tap();
  await expect(first).toHaveAttribute("aria-expanded", "true");
  await page.getByRole("button", { name: "Edit device profile" }).tap();
  const note = page.getByLabel("Device comment");
  await note.fill(long.repeat(6));
  await page.setViewportSize({ width: 844, height: 390 });
  await second.press("Enter");
  await page.getByRole("button", { name: "Stay on this page" }).press("Enter");
  await expect(note).toBeFocused();
  await expect(note).toHaveValue(long.repeat(6));
  await page.setViewportSize({ width: 320, height: 740 });
  await page
    .locator("#selected-device")
    .getByRole("button", { name: "Cancel", exact: true })
    .tap();
  await expect(first).toHaveAttribute("aria-expanded", "true");
  const section = page.getByRole("region", {
    name: "DHCP reservations",
    exact: true,
  });
  const add = section.getByRole("button", { name: "Add reservation" });
  const mac = section.locator("input").first();
  const position = () =>
    add.evaluate((el) => el.getBoundingClientRect().top + scrollY);
  await add.scrollIntoViewIfNeeded();
  const before = await position();
  await add.tap();
  await expect(mac).toBeFocused();
  await expect(mac).toHaveAccessibleDescription("Required field");
  await expect(section.locator(".field-note").first()).toBeInViewport();
  expect(Math.abs((await position()) - before)).toBeLessThan(1);
  await mac.fill("02:00:00:00:00:01");
  await add.press("Enter");
  await expect(section.locator("input").nth(1)).toBeFocused();
  await page.locator(".locale-control select").selectOption("ru");
  await expect(
    page.locator("input[aria-invalid=true]").first(),
  ).toHaveAccessibleDescription("Заполните поле");
  expect(writes).toEqual([]);
}
