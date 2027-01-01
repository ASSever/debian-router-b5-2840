import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function pathsCheck({ page }: { page: Page }, info: TestInfo) {
  page.setDefaultTimeout(7500);
  const path = "/api/network/path/editor",
    reserve = "/api/network/path/reserve";
  const a = "blue/02:00:00:00:00:01",
    b = "blue/02:00:00:00:00:02";
  const editor = page.locator(".path-editor"),
    group = page.locator(".reserve-panel");
  const calls: string[] = [];
  let changed = false,
    groupReads = 0,
    pins = 0;
  const t0 = Date.now();
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      url = new URL(r.url()).pathname;
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (url === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (url === "/api/network/transaction")
      return reply({
        transaction: null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (url === "/api/network/firewall") return reply({ enabled: false });
    if (url === "/api/network/routing")
      return reply({
        revision: "e".repeat(64),
        config: { routes: [], ipv6: null },
        observed_routes: [],
        ipv6_active: false,
      });
    if (url !== path && url !== reserve) return reply({}, 404);
    const q = r.postDataJSON();
    if (url === path) {
      calls.push(r.method() + " " + q.mode);
      if (q.mode === "read") expect(q).toEqual({ mode: "read" });
      if (q.mode === "apply") {
        expect(q.confirm && q.shared).toBe(true);
        return reply({}, 409);
      }
      const review = q.mode === "review";
      return reply({
        generation: 3,
        revision: "a".repeat(32),
        devices: [a, b],
        destinations: ["203.0.113.1"],
        at: 400,
        deadline: 422,
        allowed: 4,
        denied: 7,
        policy: { aliases: [], groups: [], rules: [] },
        forecast: [
          {
            source: a,
            packet: {
              source: "192.0.2.10",
              destination: "203.0.113.1",
              protocol: "tcp",
              port: 80,
            },
            matches: [],
            reason: "no_match",
            until: 429,
            path: "block",
          },
        ],
        shared: review,
        receipt: review ? "b".repeat(32) : undefined,
        expires: review ? 430 : undefined,
      });
    }
    if (q.action === "read") {
      expect(q).toEqual({ action: "read" });
      groupReads++;
    } else calls.push(r.method() + " " + q.action);
    if (q.action === "pin") {
      pins++;
      return route.abort();
    }
    const review = q.action === "review",
      time = Date.now() - t0 + 1500;
    const transition = {
      seq: 1,
      at_ms: 700,
      from: "block",
      to: "s11",
      reason: "confirmed",
    };
    return reply({
      group: "test",
      sources: [a, b],
      order: [11, 12],
      live: changed ? [11] : [11, 12],
      revision: "owner-session-0001.3",
      settings: { first: 11, up: 3, down: 2, pause: 10, return: "prefer" },
      decision: { status: "confirmed", fresh_until_ms: time + 10000 },
      applied: 11,
      probed_ms: time - 200,
      now_ms: time,
      history: [transition],
      manual: 0,
      pause_until_ms: 0,
      until_ms: 0,
      change: "",
      changed_ms: 0,
      outcomes: {
        11: ["ok", "ok", "ok", "ok"],
        12: ["ok", "ok", "ok", "no_reply"],
      },
      preview: review ? [transition] : undefined,
      receipt: review ? "f".repeat(64) : undefined,
      expires: review ? time + 60000 : undefined,
    });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/routing");
  const act = (id: string) => editor.locator("[data-" + id + "]");
  const item = (id: string) => group.locator("[data-" + id + "]");
  await expect(act("read")).toBeVisible();
  await expect(item("read")).toBeVisible();
  expect(calls).toEqual([]);
  expect(groupReads).toBe(0);
  await act("read").press("Enter");
  await act("add-group").click();
  const members = editor.locator("[data-group] input[type=checkbox]");
  await members.first().check();
  await members.last().check();
  await editor.locator("#path-add").click();
  await editor.locator("select[name=source]").selectOption("group:g1");
  await act("review").click();
  await expect(editor.locator(".path-review")).toBeFocused();
  await act("confirm").check();
  await expect(act("apply")).toBeDisabled();
  await act("shared").check();
  await expect(act("apply")).toBeEnabled();
  await members.last().uncheck();
  await expect(act("apply")).toHaveCount(0);
  await members.last().check();
  await expect(act("apply")).toHaveCount(0);
  await act("review").click();
  await act("confirm").check();
  await act("shared").check();
  await page.evaluate(() => {
    const wall = Date.now();
    Date.now = () => wall + 86400000;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(act("apply")).toBeEnabled();
  await item("read").press("Enter");
  await expect(group.locator(".reserve-status")).toBeFocused();
  await group.locator('select[name="first"]').selectOption("12");
  await item("preview").click();
  await item("consent").check();
  await expect(item("save")).toBeEnabled();
  await group.locator("summary").click();
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru")
      await expect(editor.locator(".path-remaining")).toContainText(
        "До истечения прогноза",
      );
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      const region =
        width === 390
          ? editor.locator(".path-review")
          : group.locator(".reserve-status");
      await region.evaluate((e) =>
        e.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        language === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("paths-" + width + ".png"),
        });
    }
  }
  changed = true;
  await page.evaluate(() =>
    document.dispatchEvent(new Event("visibilitychange")),
  );
  await expect(item("removed")).toBeVisible();
  await expect(item("save")).toHaveCount(0);
  changed = false;
  await page.evaluate(() =>
    document.dispatchEvent(new Event("visibilitychange")),
  );
  await expect(item("preview")).toBeEnabled();
  await expect(item("save")).toHaveCount(0);
  await item("discard").click();
  await item("pin-confirm").check();
  await item("pin").click();
  await expect(group.getByRole("alert")).toBeVisible();
  await expect(item("pin")).toBeDisabled();
  await act("apply").click();
  await expect(editor.getByRole("alert")).toBeFocused();
  await expect(act("apply")).toHaveCount(0);
  await act("discard").click();
  await act("read").click();
  await expect(act("generation")).toBeVisible();
  expect(calls).toEqual([
    "POST read",
    "POST review",
    "POST review",
    "POST review",
    "PUT pin",
    "PUT apply",
    "POST read",
  ]);
  expect(pins).toBe(1);
  const count = groupReads;
  await page.waitForTimeout(1700);
  expect(groupReads).toBe(count);
}
