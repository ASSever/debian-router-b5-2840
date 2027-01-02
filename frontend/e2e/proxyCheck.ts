import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function proxyCheck({ page }: { page: Page }, info: TestInfo) {
  page.setDefaultTimeout(7500);
  let run = "idle",
    revision = "a",
    writes = 0,
    stale = false;
  const active = '"' + "1".repeat(64) + '"';
  const calls: string[] = [];
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    const reply = (
      json: unknown,
      status = 200,
      headers?: Record<string, string>,
    ) => route.fulfill({ json, status, headers });
    if (path === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return reply({
        transaction: null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (!path.startsWith("/api/proxy/")) return reply({}, 404);
    calls.push(req.method() + " " + path);
    if (path === "/api/proxy/subscription" && req.method() === "GET")
      return reply({
        id: revision,
        imported: 2,
        rejected: 1,
        sources: [
          {
            id: "north111",
            name: "North",
            managed: true,
            interval_minutes: 60,
          },
          { id: "north222", name: "North" },
        ],
        rows: [
          {
            source_id: "north111",
            server_id: 7101,
            line: 1,
            protocol: "vless",
          },
          {
            source_id: "north222",
            server_id: 7102,
            line: 1,
            protocol: "hysteria2",
          },
          { source_id: "north222", line: 2, error: "unsupported_protocol" },
        ],
      });
    if (path === "/api/proxy/profile") {
      if (req.method() === "GET")
        return reply(
          {
            default: "direct",
            groups: [{ name: "pool", members: [7101, 7102], selected: 7101 }],
            rules: [],
            subscription_id: revision,
          },
          200,
          { ETag: active },
        );
      writes++;
      expect(req.headers()["if-match"]).toBe(active);
      expect(req.postDataJSON().groups[0].selected).toBe(7102);
      return reply({ error: "profile_changed" }, 409);
    }
    if (path === "/api/proxy/subscription/batch") {
      if (req.method() === "POST") {
        expect(req.postDataJSON()).toEqual({ revision, servers: [7101, 7102] });
        run = revision === "a" ? "finished" : "running";
      }
      if (run === "idle") return reply({ generation: "" });
      return reply({
        generation: "fixture",
        revision,
        target: "https://www.gstatic.com/generate_204",
        running: run === "running" && !stale,
        stale,
        results: [
          {
            line: 7101,
            status: "failed",
            reason: "timed_out",
            elapsed_ms: 1000,
            checked_at: 1798841456,
          },
          {
            line: 7102,
            status: run === "running" && !stale ? "checking" : "passed",
            elapsed_ms: 125,
            checked_at: 1798841457,
          },
        ],
      });
    }
    return reply({}, 403);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/proxy");
  const section = page.locator(".proxy-workspace"),
    select = page.locator(".locale-control select");
  await select.selectOption("en");
  const rows = section.locator(".proxy-rows li"),
    toolbar = section.locator(".proxy-tools");
  await expect(rows).toHaveCount(3);
  await toolbar.locator("select").selectOption("vless");
  await expect(rows).toHaveCount(1);
  await toolbar.locator("input").fill("north222");
  await expect(rows).toHaveCount(0);
  await toolbar.locator("select").selectOption("");
  await expect(rows).toHaveCount(2);
  await toolbar.locator("input").fill("");
  const pick = section.locator(".proxy-rows input");
  await pick.first().check();
  await pick.last().check();
  await section
    .getByText("Check selected servers", { exact: true })
    .press("Enter");
  const results = section.locator(".proxy-batch ol");
  await expect(results.locator("li").first()).toContainText("Hysteria2");
  await expect(results).toContainText("timed out");
  const edit = section.getByText("Edit proxy profile", { exact: true });
  await edit.click();
  await expect(section.locator("#proxy-routing-title")).toBeFocused();
  const member = section.getByLabel("Active member");
  await expect(member).toHaveValue("7101");
  await member.selectOption("7102");
  await expect(section.locator(".proxy-import textarea")).toBeDisabled();
  for (const lang of ["ru", "en"]) {
    await select.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      for (const area of [toolbar, section.locator(".proxy-current")]) {
        await area.evaluate((el) =>
          el.scrollIntoView({ block: "start", behavior: "instant" }),
        );
        await expect
          .poll(() => page.evaluate(measureTargets))
          .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
        if (
          info.project.name === "chromium" &&
          lang === "ru" &&
          [390, 1440].includes(width) &&
          area === toolbar
        )
          await page.screenshot({
            path: info.outputPath("proxy-" + width + ".png"),
          });
      }
    }
  }
  const review = section.getByText("Review proxy profile", { exact: true });
  await review.click();
  const back = section.getByText("Back to editing", { exact: true });
  await expect(back).toBeFocused();
  await back.press("Enter");
  await expect(member).toHaveValue("7102");
  expect(writes).toBe(0);
  await review.click();
  await section.getByText("Apply proxy profile", { exact: true }).click();
  await expect(section.getByRole("alert")).toContainText("Rules changed");
  await expect(review).toBeDisabled();
  const close = section.getByText("Cancel", { exact: true });
  await close.click();
  const guard = page.getByRole("dialog", { name: "Unsaved changes" });
  await guard.getByText("Stay on this page").click();
  await expect(member).toHaveValue("7102");
  await close.click();
  await guard.getByText("Discard changes and continue").click();
  await expect(edit).toBeFocused();
  revision = "b";
  run = "idle";
  const reload = section.getByText("Reload sources", { exact: true });
  await reload.click();
  await expect(results).toHaveCount(0);
  await pick.first().check();
  await pick.last().check();
  await section.getByText("Check selected servers", { exact: true }).click();
  await expect(
    section.getByText("Cancel checks", { exact: true }),
  ).toBeVisible();
  stale = true;
  await expect(section.getByRole("alert")).toContainText(
    "saved subscription changed",
  );
  await expect(results).toHaveCount(0);
  await expect(edit).toBeDisabled();
  expect(writes).toBe(1);
  expect(calls.filter((s) => s.startsWith("POST"))).toHaveLength(2);
}
