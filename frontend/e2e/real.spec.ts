import { registeredPages, mobileCases } from "./mobileMatrix";
import { measureTargets } from "./touchAudit";
import { randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

function admin(page: Page) {
  return page.getByRole("region", { name: "Administrator session" });
}

async function signIn(page: Page, password: string) {
  try {
    await admin(page)
      .getByLabel("Administrator password", { exact: true })
      .fill(password);
  } catch {
    throw new Error("Unable to populate the password field");
  }
  await admin(page)
    .getByRole("button", { name: "Sign in", exact: true })
    .click();
}

async function replacePassword(
  page: Page,
  peer: Page,
  current: string,
  replacement: string,
  editing = false,
) {
  const panel = admin(page);
  // Opening the optional editor moves focus on the next animation frame.
  if (editing)
    await expect(
      panel.getByLabel("Current administrator password"),
    ).toBeFocused();
  try {
    await panel.getByLabel("Current administrator password").fill(current);
    await panel.getByLabel("New password").fill(replacement);
  } catch {
    throw new Error("Unable to populate the password change form");
  }
  // Measure propagation to the peer after the server revokes the session.
  // Never retry this write or include credentials in a failure diagnostic.
  const submit = panel.getByRole("button", {
    name: "Change password",
    exact: true,
  });
  await expect(submit).toBeEnabled();
  const [request] = await Promise.all([
    page.waitForRequest(
      (r) =>
        new URL(r.url()).pathname === "/api/auth/password" &&
        r.method() === "PUT",
      { timeout: 5000 },
    ),
    editing ? submit.press("Enter") : submit.click(),
  ]);
  const response = await request.response();
  expect(response?.status()).toBe(204);
  await Promise.all(
    [page, peer].map((tab) =>
      expect(
        admin(tab).getByRole("button", { name: "Sign in", exact: true }),
      ).toBeVisible(),
    ),
  );
}

async function expectProtected(page: Page, visible: boolean) {
  await page.getByRole("link", { name: "System", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Download backup" }),
  ).toHaveCount(visible ? 1 : 0);
  await page.getByRole("link", { name: "Internet", exact: true }).click();
  const wizard = page.getByRole("region", { name: "Choose WAN and LAN ports" });
  await expect(
    wizard.getByRole("button", { name: "Refresh ports" }),
  ).toHaveCount(visible ? 1 : 0);
  await expect(
    page.getByLabel("IPv4 address / prefix", { exact: true }),
  ).toHaveCount(visible ? 1 : 0);
  await expect(page.getByLabel("PPPoE password")).toHaveCount(visible ? 1 : 0);
}

async function checkLocalizedLayout(page: Page) {
  const paths = (await registeredPages(page)).map((row) => row.path);
  for (const locale of ["ru", "en"]) {
    const language = page.getByRole("combobox", { name: /^(Language|Язык)$/ });
    await language.selectOption(locale);
    for (const path of paths) {
      await page.goto(path);
      await expect(page.locator("html")).toHaveAttribute("lang", locale);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expect(
        page.getByRole("button", {
          name: locale === "ru" ? "Выйти" : "Sign out",
          exact: true,
        }),
      ).toBeVisible();
      await expect(page.locator(mobileCases[path].panel).first()).toBeVisible();
      for (const width of [320, 360, 390, 768, 1024, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        const toggle = page.locator(".navigation-toggle");
        if (
          (await toggle.isVisible()) &&
          (await toggle.getAttribute("aria-expanded")) === "false"
        )
          await toggle.press("Enter");
        for (const state of ["initial", "expanded"]) {
          if (state === "expanded") {
            const opened = await page.evaluate(() => {
              const nodes = document.querySelectorAll<HTMLDetailsElement>(
                "details:not([open])",
              );
              nodes.forEach((el) => {
                el.dataset.testOpen = "";
                el.open = true;
              });
              return nodes.length;
            });
            if (!opened) continue;
          }
          const report = await page.evaluate(measureTargets);
          const layout = await page.evaluate(() => {
            const hiddenLabels = Array.from(
              document.querySelectorAll<HTMLElement>(
                ".ui-table tbody :is(th,td),.traffic-table tbody :is(th,td)",
              ),
            ).filter((cell) => cell.offsetWidth && !cell.dataset.label);
            const wide = Array.from(
              document.querySelectorAll<HTMLElement>(
                ".ui-page, .dashboard-body, main form:not(dialog form), main fieldset",
              ),
            ).filter(
              (el) => el.clientWidth && el.scrollWidth > el.clientWidth + 1,
            );
            return { unlabelled: hiddenLabels.length, wide: wide.length };
          });
          expect(layout, `${locale} ${path} at ${width}px, ${state}`).toEqual({
            unlabelled: 0,
            wide: 0,
          });
          expect(report.total).toBeGreaterThan(0);
          expect(
            report,
            `${locale} ${path} at ${width}px, ${state}`,
          ).toMatchObject({
            small: 0,
            overlaps: 0,
            covered: 0,
            excess: 0,
          });
          if (state === "expanded")
            await page.evaluate(() => {
              document
                .querySelectorAll<HTMLDetailsElement>("details[data-test-open]")
                .forEach((el) => {
                  el.open = false;
                  delete el.dataset.testOpen;
                });
            });
        }
      }
    }
    await page.setViewportSize({ width: 320, height: 720 });
    const name = locale === "ru" ? "Восстановить архив" : "Restore archive";
    const files = page.getByRole("region", {
      name: locale === "ru" ? "Файл настроек" : "Settings file",
    });
    await expect(files).toBeVisible();
    const check = files.getByRole("button", {
      name: locale === "ru" ? "Проверить файл" : "Check file",
    });
    await expect(check).toBeDisabled();
    await expect(
      files.getByRole("button", { name: /Применить|Apply/ }),
    ).toHaveCount(0);
    const open = page.getByRole("button", { name, exact: true });
    await open.focus();
    await page.keyboard.press("Shift+Tab");
    await page.keyboard.press("Tab");
    await expect(open).toBeFocused();
    expect(await open.evaluate((el) => getComputedStyle(el).outlineStyle)).toBe(
      "solid",
    );
    await page.keyboard.press("Enter");
    const modal = page.getByRole("dialog", { name });
    await expect(modal).toBeVisible();
    expect(
      await modal.evaluate((el) => el.getBoundingClientRect().width),
    ).toBeLessThan(320);
    await page.keyboard.press("Escape");
    await expect(modal).toBeHidden();
    await expect(open).toBeFocused();
  }
  await page.setViewportSize({ width: 1440, height: 900 });
}

test("one administrator session protects every section across two tabs", async ({
  page,
  context,
}) => {
  test.setTimeout(120_000);
  const initial = process.env.B5_E2E_INITIAL;
  if (!initial)
    throw new Error("The isolated administrator fixture is required");
  const password = randomBytes(24).toString("base64url");
  const replacement = randomBytes(24).toString("base64url");
  const peer = await context.newPage();
  const dashboardStatus = () =>
    page.evaluate(async () => (await fetch("/api/dashboard")).status);
  const interfaceStatus = () =>
    page.evaluate(async () => (await fetch("/api/network/interfaces")).status);
  for (const tab of [page, peer]) {
    await tab.goto("/");
    await expect(
      admin(tab).getByRole("button", { name: "Sign in", exact: true }),
    ).toBeVisible();
    await expect(
      tab.getByLabel("Administrator password", { exact: true }),
    ).toHaveCount(1);
    await expectProtected(tab, false);
  }
  expect(await dashboardStatus()).toBe(401);
  expect(await interfaceStatus()).toBe(401);

  await page.getByLabel("Panel layout").selectOption("workstation");
  await expect(page.locator("nav")).toHaveCount(0);
  await signIn(page, randomBytes(24).toString("base64url"));
  await expect(
    admin(page).getByText("The administrator password is incorrect."),
  ).toBeVisible();
  expect(await dashboardStatus()).toBe(401);

  await signIn(page, initial);
  await expect(admin(peer).getByLabel("New password")).toBeVisible();
  expect(await dashboardStatus()).toBe(403);
  expect(await interfaceStatus()).toBe(403);
  await expect(page.locator("nav")).toHaveCount(0);
  await expect(admin(page).getByLabel("New password")).toBeVisible();
  await replacePassword(page, peer, initial, password);
  expect(await interfaceStatus()).toBe(401);

  await signIn(page, password);
  await expect(
    page.getByRole("heading", { name: "Overview", level: 1 }),
  ).toBeVisible();
  await expect(page.getByRole("region", { name: "Dashboard" })).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Router availability" }),
  ).toBeVisible();
  await page.getByLabel("Panel layout").selectOption("classic");
  for (const tab of [page, peer]) await expectProtected(tab, true);
  expect(await dashboardStatus()).toBe(200);
  expect(await interfaceStatus()).toBe(200);
  await peer.getByLabel("PPPoE password").fill("unsaved-fixture-input");
  await admin(page)
    .getByRole("button", { name: "Change password", exact: true })
    .click();
  await replacePassword(page, peer, password, replacement, true);
  for (const tab of [page, peer]) await expectProtected(tab, false);
  expect(await dashboardStatus()).toBe(401);

  await signIn(peer, replacement);
  for (const tab of [page, peer]) await expectProtected(tab, true);
  await expect(peer.getByLabel("PPPoE password")).toHaveValue("");
  await peer.getByRole("link", { name: "Monitoring", exact: true }).click();
  await expect(peer.getByRole("region", { name: "Dashboard" })).toBeVisible();
  await expectProtected(peer, true);

  for (const tab of [page, peer]) {
    expect(
      await tab.evaluate(
        () => localStorage.length === 0 && sessionStorage.length === 0,
      ),
    ).toBe(true);
  }
  await checkLocalizedLayout(page);
  expect(
    await page.evaluate(() => ({
      local: Object.entries(localStorage),
      session: Object.entries(sessionStorage),
    })),
  ).toEqual({ local: [["debian-router.locale", "en"]], session: [] });
  await peer.locator(".panel-choice select").selectOption("workstation");
  await peer.getByLabel("PPPoE password").fill("fixture-that-must-disappear");
  await admin(page)
    .getByRole("button", { name: "Sign out", exact: true })
    .click();
  await expect(
    admin(peer).getByRole("button", { name: "Sign in", exact: true }),
  ).toBeVisible();
  await peer.goBack();
  await expect(peer.locator("nav")).toHaveCount(0);
  await expect(peer.locator("input[type=password]")).toHaveValue("");
  await peer.locator(".panel-choice select").selectOption("classic");
  for (const tab of [page, peer]) await expectProtected(tab, false);
  expect(await dashboardStatus()).toBe(401);
  expect(await interfaceStatus()).toBe(401);
});

test("workstation loads only local assets under the real content policy", async ({
  page,
}) => {
  const external: string[] = [];
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", () => {
      document.documentElement.dataset.policyViolation = "yes";
    });
  });
  await page.goto("/");
  const origin = new URL(page.url()).origin;
  page.on("request", (request) => {
    if (new URL(request.url()).origin !== origin)
      external.push(request.resourceType());
  });
  await page.locator(".panel-choice select").selectOption("workstation");
  const response = await page.reload();
  expect(response?.headers()["content-security-policy"]).toContain(
    "style-src 'self'",
  );
  await expect(page.locator(".page-shell")).toHaveCSS(
    "background-color",
    "rgb(14, 19, 27)",
  );
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  await expect(page.locator("html")).not.toHaveAttribute(
    "data-policy-violation",
    "yes",
  );
  expect(external).toEqual([]);
});

test("known pages reload and mobile navigation works by keyboard and browser history", async ({
  page,
}) => {
  test.setTimeout(90_000);
  await page.goto("/");
  for (const { path, title } of await registeredPages(page)) {
    for (const url of path === "/" ? [path] : [path, path + "/"]) {
      expect((await page.goto(url))?.status()).toBe(200);
      const heading = page.getByRole("heading", { name: title, level: 1 });
      await expect(heading).toBeVisible();
      expect((await page.reload())?.status()).toBe(200);
      await expect(heading).toBeVisible();
    }
  }
  for (const path of [
    "/api/unknown",
    "/assets/missing.js",
    "/lan/unknown",
    "/LAN",
    "/unknown",
  ]) {
    const reply = await page.evaluate(async (url) => {
      const response = await fetch(url);
      return {
        status: response.status,
        type: response.headers.get("content-type"),
      };
    }, path);
    expect(reply.status).toBe(404);
    expect(reply.type).not.toContain("text/html");
  }

  await page.setViewportSize({ width: 390, height: 844 });
  const button = page.getByRole("button", { name: "Menu" });
  await button.focus();
  await page.keyboard.press("Enter");
  await expect(button).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Tab");
  await expect(
    page.getByRole("link", { name: "Overview", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(button).toBeFocused();
  await page.keyboard.press("Enter");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(
    page.getByRole("heading", { name: "Overview", level: 1 }),
  ).toBeFocused();
  await page.goBack();
  await expect(
    page.getByRole("heading", { name: "System", level: 1 }),
  ).toBeVisible();
  await page.goForward();
  await expect(
    page.getByRole("heading", { name: "Overview", level: 1 }),
  ).toBeVisible();
});
