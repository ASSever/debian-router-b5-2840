import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkFileOperation({ page }: { page: Page }) {
  let id = "d" + "3".repeat(31);
  const proof = "a".repeat(64);
  const receipt = "p1.1234567890." + "b".repeat(64);
  const panel = "https://router.home.arpa:8443/";
  let stage = "idle",
    ready = "unsupported",
    posts = 0,
    reads = 0,
    decisions = 0,
    verified = false;
  let until = 0;
  const documentText = "schema: 1";
  const track = async (p: Page) => {
    await p.route("**/api/**", (route) => {
      const req = route.request();
      const { pathname } = new URL(req.url());
      const now = new Date().toISOString();
      const state = {
        stage,
        server_time: now,
        verified,
        panel,
        ...(stage === "idle"
          ? {}
          : {
              id,
              revision: "12",
              gateway: "192.0.2.1",
              previous_gateway: "198.51.100.1",
              deadline: new Date(until).toISOString(),
              ...(verified ? { proof } : {}),
            }),
      };
      if (pathname === "/api/auth/session")
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      if (pathname === "/api/network/transaction")
        return route.fulfill({
          json: { server_time: now, transaction: null, can_confirm: false },
        });
      if (pathname === "/api/config/operation") {
        reads++;
        return route.fulfill({ json: state });
      }
      if (pathname === "/api/config/compare") {
        expect(req.headers()["x-router-plan"]).toBe("1");
        const row = {
          number: 1,
          action: "delete",
          path: "sections.devices.items[example]",
          owner: "devices",
          risk: ["removal"],
          restart: [],
          requires: [],
          check: "profiles",
        };
        return route.fulfill({
          headers: { "X-Router-Plan": ready, ETag: JSON.stringify(receipt) },
          json: {
            mode: "preview",
            receipt,
            expires_at: new Date(Date.now() + 90000).toISOString(),
            deletions: 1,
            new_address: "192.0.2.1",
            rows: [
              row,
              {
                ...row,
                number: 2,
                owner: "units",
                action: "change",
                risk: ["startup"],
                path: "sections.services.units[monitor].mode",
                after: "disabled",
              },
            ],
          },
        });
      }
      if (pathname === "/api/config/apply") {
        expect(req.headers()["if-match"]).toBe(JSON.stringify(receipt));
        const body = req.postDataJSON();
        expect(
          body.confirm &&
            body.document === documentText &&
            body.format === "yaml",
        ).toBe(true);
        posts++;
        if (posts === 1)
          return route.fulfill({
            status: 412,
            json: { error: "preview_stale" },
          });
        stage = "waiting";
        until = Date.now() + 100000;
        return route.abort();
      }
      if (
        pathname === "/api/config/confirm" ||
        pathname === "/api/config/cancel"
      ) {
        decisions++;
        const body = req.postDataJSON();
        expect(body.id === id && body.confirm).toBe(true);
        if (pathname.endsWith("/confirm")) {
          expect(body.client_verified && body.proof === proof).toBe(true);
          stage = "confirmed";
        } else stage = "rolled-back";
        return route.abort();
      }
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    });
  };
  await track(page);
  await page.setViewportSize({ width: 320, height: 760 });
  await page.goto("/system");
  const files = page.locator(".settings-files");
  const apply = files.getByRole("button", { name: "Apply settings file" });
  const banner = page.locator(".file-operation");
  async function compare() {
    await files.locator("input[type=file]").setInputFiles({
      name: "fixture.yml",
      mimeType: "application/yaml",
      buffer: Buffer.from(documentText),
    });
    await files
      .getByRole("button", { name: "Check file", exact: true })
      .press("Enter");
    await expect(files.getByText("Items to remove")).toBeVisible();
    await expect(files.getByText(/Services that may stop/)).toBeVisible();
    await expect(
      files.getByText("New sign-in address", { exact: false }).first(),
    ).toBeVisible();
  }
  async function submit() {
    await compare();
    await expect(apply).toBeDisabled();
    await files.getByRole("checkbox").check();
    await files.locator("input[type=password]").fill("synthetic-value");
    await expect(apply).toBeEnabled();
    await apply.press("Enter");
    await page.keyboard.press("Enter");
    await expect(apply).toHaveCount(0);
    await expect(banner).toBeFocused();
  }
  await compare();
  await expect(apply).toHaveCount(0);
  ready = "ready";
  await submit();
  await expect(banner).toContainText("The check expired");
  expect(posts).toBe(1);
  await submit();
  await expect(banner).toContainText("The response was lost");
  await expect(banner.getByRole("timer")).toBeVisible();
  await expect(
    banner.getByRole("link", { name: /trusted panel/ }),
  ).toHaveAttribute("href", panel);
  await expect(
    banner.getByRole("button", { name: "Confirm file settings" }),
  ).toBeDisabled();
  expect(posts).toBe(2);
  expect(
    await page.evaluate(
      () =>
        document.documentElement.scrollWidth <=
        document.documentElement.clientWidth,
    ),
  ).toBe(true);
  const saved = await page.evaluate(() =>
    JSON.stringify([
      localStorage,
      sessionStorage,
      location.href,
      history.state,
    ]),
  );
  expect(saved).toContain(id);
  for (const field of [
    "synthetic-value",
    receipt,
    proof,
    documentText,
    "fixture.yml",
  ])
    expect(saved).not.toContain(field);
  verified = true;
  await page.reload();
  await expect(banner.getByRole("timer")).toBeVisible();
  await banner.getByRole("checkbox").check();
  await banner.locator("input[type=password]").fill("synthetic-value");
  await banner
    .getByRole("button", { name: "Confirm file settings" })
    .press("Enter");
  await expect(banner).toContainText("The router confirmed the file settings.");
  expect(decisions).toBe(1);
  expect(
    await page.evaluate(() => JSON.stringify(sessionStorage)),
  ).not.toContain(id);
  // A different operation ends while the first tab is closed.
  const context = page.context();
  await page.close();
  id = "d" + "4".repeat(31);
  stage = "rolled-back";
  verified = false;
  const other = await context.newPage();
  await other.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://router.test") return route.abort();
    if (["/assets/app.js", "/assets/app.css"].includes(url.pathname))
      return route.fulfill({ path: "dist" + url.pathname });
    if (route.request().isNavigationRequest())
      return route.fulfill({ path: "dist/index.html" });
    return route.abort();
  });
  await track(other);
  await other.goto("/system");
  await expect(other.locator(".file-operation")).toContainText(
    "The router restored the previous settings.",
  );
  await other.getByLabel("Language").selectOption("ru");
  await expect(other.locator(".file-operation")).toContainText(
    "Роутер восстановил прежние настройки.",
  );
  expect(reads).toBeGreaterThanOrEqual(5);
  expect(posts).toBe(2);
  expect(decisions).toBe(1);
}

export async function checkFileReview(
  { page }: { page: Page },
  info: TestInfo,
) {
  const receipt = (v: string) => "p1.1234567890." + v.repeat(64);
  const id = "a".repeat(32);
  let revision = "14",
    checks = 0;
  const writes: string[] = [];
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      path = new URL(r.url()).pathname;
    if (r.method() !== "GET" && path !== "/api/config/compare")
      writes.push(path);
    const now = new Date().toISOString();
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/network/transaction")
      return route.fulfill({
        json: { transaction: null, server_time: now, can_confirm: false },
      });
    if (path === "/api/config/operation")
      return route.fulfill({
        json: {
          id,
          stage: "confirmed",
          revision,
          verified: false,
          server_time: now,
          panel: "https://router.home.arpa:8443/",
        },
      });
    if (path !== "/api/config/compare")
      return route.fulfill({ status: 503, json: {} });
    checks++;
    const row = {
      action: "change",
      owner: "devices",
      before: "alpha",
      after: "beta",
      check: "profiles",
      risk: [],
      requires: [],
      restart: [],
    };
    const plan = {
      mode: "preview",
      receipt: receipt(checks === 1 ? "b" : "c"),
      expires_at: new Date(Date.now() + 90000).toISOString(),
      deletions: 0,
      rows: Array.from({ length: checks === 1 ? 26 : 2 }, (_, i) => ({
        ...row,
        number: i + 1,
        path: "sections.devices.items[" + i + "].name",
      })),
    };
    if (checks === 2) {
      expect(r.headers()["if-match"]).toBe(JSON.stringify(receipt("b")));
      return route.fulfill({
        status: 412,
        json: { error: "preview_stale", preview: plan },
      });
    }
    return route.fulfill({
      json: plan,
      headers: { "X-Router-Plan": "ready", ETag: JSON.stringify(plan.receipt) },
    });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/system");
  const files = page.locator("#settings-file"),
    banner = page.locator("#file-operation");
  await expect(banner).toContainText("Server revision · 14");
  await files.locator("input[type=file]").setInputFiles({
    name: "check.json",
    mimeType: "application/json",
    buffer: Buffer.from("{}"),
  });
  const button = (name: string) =>
    files.getByRole("button", { name, exact: true });
  await button("Check file").press("Enter");
  const password = files.locator("[type=password]");
  await expect(files.locator("[data-file-row]")).toHaveCount(25);
  await expect(password).toHaveCount(0);
  await button("Show more changes").click();
  await expect(files.locator("[data-file-row]")).toHaveCount(26);
  await files.getByRole("checkbox").check();
  await password.fill("unused-value");
  await button("Clear file").click();
  const guard = page.getByRole("dialog", { name: "Unsaved changes" });
  await guard.getByText("Stay on this page").click();
  await expect(password).toHaveValue("unused-value");
  await button("Recheck comparison").click();
  await guard.getByText("Discard changes and continue").click();
  await expect(files.getByRole("alert")).toContainText("out of date");
  await expect(files.locator("[data-state=conflict]")).toHaveCount(1);
  await expect(password).toHaveCount(0);
  await button("Recheck comparison").click();
  await expect(password).toHaveValue("");
  await expect(files.getByRole("checkbox")).not.toBeChecked();
  for (const lang of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await files
        .locator(".settings-result")
        .evaluate((el) =>
          el.scrollIntoView({ block: "start", behavior: "instant" }),
        );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, covered: 0, overlaps: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("comparison-" + width + ".png"),
        });
    }
  }
  await page.locator(".locale-control select").selectOption("en");
  await password.fill("private-never-applied");
  await files.getByRole("checkbox").check();
  revision = "15";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(banner).toContainText("Server revision · 15");
  await expect(files.getByRole("alert")).toContainText("operation changed");
  await expect(password).toHaveCount(0);
  await button("Recheck comparison").click();
  await expect(password).toHaveValue("");
  await expect(files.getByRole("checkbox")).not.toBeChecked();
  expect(checks).toBe(4);
  expect(writes).toEqual([]);
}
