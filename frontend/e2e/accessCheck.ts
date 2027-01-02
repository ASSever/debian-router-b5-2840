import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function accessCheck({ page }: { page: Page }, info: TestInfo) {
  const row = {
    current: true,
    id: "a".repeat(32),
    created: 1700000000,
    seen: 1700000002,
    expires: 1700003600,
    limit: 1700043200,
  };
  const other = { ...row, current: false, id: "b".repeat(32), seen: 0 };
  const revision = "2".repeat(64);
  const state = {
    revision,
    sessions: [other, row],
    policy: { idle: 60, absolute: 720 },
  };
  const cert = {
    name: "router.test",
    revision,
    fingerprint: "a".repeat(64),
    staged: "b".repeat(64),
    original: true,
    invalid: false,
    expired: false,
    expires: "2032-01-02T03:04:05Z",
    https443: false,
    https8443: true,
    ipv6: false,
  };
  const attempts: string[] = [];
  let status = { ...cert, deadline: undefined as string | undefined };
  let lost = false;
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      path = new URL(r.url()).pathname;
    const reply = (json: unknown, code = 200) =>
      route.fulfill({
        json,
        status: code,
        headers: { Date: new Date().toUTCString() },
      });
    if (path === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (path === "/api/auth/sessions") {
      if (r.method() === "GET") return reply(state);
      const d = r.postDataJSON();
      attempts.push(d.action);
      expect(d.id).toBe(other.id);
      expect(d.confirm).toBe(true);
      expect(d.revision).toBe(revision);
      return reply({}, 409);
    }
    if (path === "/api/lan-tls") {
      if (r.method() === "GET") return lost ? reply({}, 503) : reply(status);
      const { action, confirm, fingerprint } = r.postDataJSON();
      attempts.push(action);
      expect(confirm).toBe(true);
      if (action === "import") {
        status = {
          ...status,
          original: false,
          revision: "3".repeat(64),
          fingerprint: cert.staged,
          deadline: new Date(Date.now() + 90000).toISOString(),
        };
        return reply(status);
      }
      expect(action).toBe("confirm");
      expect(fingerprint).toBe(cert.staged);
      return route.abort();
    }
    return reply({}, 503);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/system");
  const account = page.locator("[data-sessions]"),
    tls = page.locator("[data-lan-cert]");
  const locale = page.locator(".locale-control select");
  await locale.selectOption("en");
  const password = account.locator("[name=password]"),
    confirm = account.locator("[name=confirm]");
  const submit = account.locator("[type=submit]");
  const operation = account.locator("select");
  const guard = page.getByRole("dialog", { name: "Unsaved changes" });
  await expect(account.locator("article").first()).toHaveAttribute(
    "data-current",
    "true",
  );
  await expect(account.locator("[data-current=false]")).toContainText(
    "Unavailable",
  );
  await expect(operation.locator('option[value="' + row.id + '"]')).toHaveCount(
    0,
  );
  await password.fill("fixture");
  await confirm.check();
  await operation.selectOption("all");
  await guard.getByText("Stay on this page").click();
  await expect(operation).toHaveValue("policy");
  await expect(confirm).toBeChecked();
  await operation.selectOption("all");
  await guard.getByText("Discard changes and continue").click();
  await expect(operation).toHaveValue("all");
  await expect(password).toHaveValue("");
  await expect(confirm).not.toBeChecked();
  await operation.selectOption("policy");
  await account.locator("[name=absolute]").fill("1");
  await password.fill("fixture");
  await confirm.check();
  await submit.click();
  await expect(account.getByRole("alert")).toContainText("Check both");
  await account.locator("[type=reset]").click();
  await account.locator("[data-current=false] button").click();
  await expect(operation).toBeFocused();
  await expect(operation).toHaveValue(other.id);
  await expect(tls.locator("a")).toHaveAttribute(
    "href",
    "/api/lan-tls/certificate",
  );
  await expect(tls.locator("[style]")).toHaveCount(0);
  for (const lang of ["ru", "en"]) {
    await locale.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      for (const panel of [tls, account]) {
        await panel.locator(".access-head button").first().focus();
        await panel.evaluate((el) =>
          el.scrollIntoView({ block: "start", behavior: "instant" }),
        );
        await expect
          .poll(() => page.evaluate(measureTargets))
          .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
        if (
          info.project.name === "chromium" &&
          lang === "ru" &&
          [390, 1440].includes(width)
        )
          await page.screenshot({
            path: info.outputPath(
              (panel === account ? "users-" : "tls-") + width + ".png",
            ),
          });
      }
      await expect(operation).toHaveValue(other.id);
    }
  }
  expect(attempts).toEqual([]);
  await password.fill("fixture");
  await confirm.check();
  await submit.press("Enter");
  await expect(account.locator(".access-feedback")).toContainText(
    "Sessions changed",
  );
  await expect(operation).toBeDisabled();
  await account.locator(".access-head button").first().click();
  await expect(operation).toHaveValue("policy");
  const send = async () => {
    await tls.locator("[name=password]").fill("fixture");
    await tls.locator("[name=confirm]").check();
    await tls.locator("[type=submit]").click();
  };
  await send();
  await expect(tls.locator("[data-fingerprint]")).toHaveText(cert.staged);
  await tls.locator("select").selectOption("confirm");
  const sha = tls.locator("[name=fingerprint]");
  await sha.fill(cert.fingerprint);
  await send();
  await expect(tls.locator(".access-feedback")).toContainText(
    "Change not confirmed",
  );
  await expect(sha).toHaveCount(0);
  const refresh = tls.locator(".access-head button");
  await refresh.click();
  await tls.locator("select").selectOption("confirm");
  await sha.fill("BB:".repeat(31) + "BB");
  await send();
  await expect(tls.locator(".access-feedback")).toContainText(
    "Change not confirmed",
  );
  lost = true;
  await refresh.click();
  await expect(tls.locator(".access-feedback")).toContainText("unavailable");
  await expect(tls.locator("a")).toHaveCount(0);
  await expect(tls.locator("form")).toHaveCount(0);
  expect(attempts).toEqual(["revoke", "import", "confirm"]);
}
