import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function zapretCheck({ page }: { page: Page }, info: TestInfo) {
  const address = "/api/zapret/";
  const initial = {
    revision: "a".repeat(64),
    profile: "alt11",
    exceptions: ["^voice.example.org", "games.example.net"],
    lan: "enp2s0",
    wan: "enp1s0",
    enabled: true,
    active: true,
    compatible: true,
    queued: true,
    packets: 312,
  };
  const changed = {
    ...initial,
    revision: "b".repeat(64),
    profile: "alt11-tcp",
  };
  let current = initial;
  let failRead = false;
  const writes: string[] = [];
  let reads = 0;
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      path = new URL(r.url()).pathname;
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (path === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return reply({
        transaction: null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (path === "/api/proxy/subscription")
      return reply({
        id: "a",
        rows: [],
        sources: [],
        imported: 0,
        rejected: 0,
      });
    if (path === address + "status" && r.method() === "GET") {
      reads++;
      return failRead
        ? reply({ error: "zapret_unavailable" }, 503)
        : reply(current);
    }
    if (path.startsWith(address) && r.method() === "POST") {
      writes.push(path);
      expect(r.postDataJSON()).toEqual({
        revision: initial.revision,
        profile: "alt11-tcp",
      });
      current = changed;
      return reply({ error: "zapret_changed" }, 409);
    }
    return reply({}, 404);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/proxy");
  const panel = page.locator(".zapret-panel");
  const locale = page.locator(".locale-control select");
  await locale.selectOption("en");
  const reload = panel.getByText("Reload Zapret status", { exact: true });
  const field = panel.locator("textarea");
  await expect(reload).toBeVisible();
  expect(reads).toBe(0);
  await reload.press("Enter");
  await expect(field).toHaveValue(initial.exceptions.join("\n"));
  await field.fill("test.example.org\n\n203.0.113.1");
  await expect(panel.getByRole("alert")).toContainText("Line 3");
  await expect(panel.getByText("Review exclusions")).toBeDisabled();
  await expect(panel.getByText("Disable Zapret")).toBeDisabled();
  await reload.click();
  const guard = page.getByRole("dialog", { name: "Unsaved changes" });
  await guard.getByText("Stay on this page").click();
  await expect(field).toHaveValue(/203/);
  expect(reads).toBe(1);
  await field.fill("^demo.example");
  await panel.getByText("Review exclusions").click();
  const back = panel.getByText("Back to editing");
  await expect(back).toBeFocused();
  await back.press("Enter");
  await expect(panel.getByText("Review exclusions")).toBeFocused();
  await reload.click();
  await guard.getByText("Discard changes and continue").click();
  await expect(field).toHaveValue(initial.exceptions.join("\n"));
  const selector = panel.locator("select");
  await selector.selectOption("alt11-tcp");
  await expect(field).toBeDisabled();
  const review = panel.getByText("Review traffic profile");
  for (const lang of ["ru", "en"]) {
    await locale.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await panel.evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      await expect(selector).toHaveValue("alt11-tcp");
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("zapret-" + width + ".png"),
        });
    }
  }
  await review.press("Enter");
  await expect(back).toBeFocused();
  await expect(panel.getByText(/Applying restarts/)).toBeVisible();
  await back.click();
  await expect(review).toBeFocused();
  expect(writes).toEqual([]);
  await review.click();
  await panel
    .getByRole("button", { name: "Apply traffic profile", exact: true })
    .click();
  await expect(panel.getByRole("alert")).toContainText("Zapret changed");
  await expect(panel.getByText(changed.revision.slice(0, 12))).toBeVisible();
  await expect(selector).toBeDisabled();
  expect(writes).toEqual([address + "profile"]);
  expect(reads).toBe(3);
  failRead = true;
  await reload.click();
  await expect(panel.getByRole("alert")).toContainText("unavailable");
  failRead = false;
  await reload.click();
  await expect(selector).toBeEnabled();
  expect(reads).toBe(5);
  expect(writes).toHaveLength(1);
}
