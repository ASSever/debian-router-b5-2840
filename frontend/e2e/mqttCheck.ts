import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkMQTT({ page }: { page: Page }, info: TestInfo) {
  let settings = {
    broker: "mqtts://broker.example.test:8883",
    client_id: "test-ui",
    topic_prefix: "lab/b5",
    interval_seconds: 30,
    enabled: true,
    ca: "",
    plain_lan: false,
    home_assistant_discovery: true,
  };
  let version = 1,
    manual = false,
    writes = 0,
    reads = 0,
    fail = false,
    mode = "online";
  const snapshot = () => ({
    revision: String(version).repeat(32),
    settings,
    manual,
    configured: true,
    state: mode,
    tested: false,
    ...(mode === "online" ? { published: "2026-12-17T09:10:11Z" } : {}),
  });
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    const send = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (path === "/api/auth/session")
      return send({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return send({
        transaction: null,
        can_confirm: false,
        server_time: new Date().toISOString(),
      });
    if (path !== "/api/mqtt") return send({}, 404);
    if (req.method() === "GET") {
      reads++;
      if (fail) return send({}, 503);
      return send(snapshot());
    }
    expect(req.method()).toBe("PUT");
    writes++;
    const { change, confirm } = req.postDataJSON();
    expect(confirm).toBe(true);
    expect(change.revision).toBe(snapshot().revision);
    expect(change.credentials).toBeUndefined();
    expect(change.settings.broker).toBe(settings.broker);
    if (change.test) {
      if (writes === 1) return send({ error: "mqtt_test_failed" }, 422);
      return send({ ...snapshot(), tested: true });
    }
    mode = "connecting";
    version++;
    settings = change.settings;
    if (writes === 4) return route.abort("timedout");
    return send(snapshot());
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/mqtt");
  const panel = page.locator('[aria-label="MQTT"]'),
    edit = panel.locator('[data-edit="mqtt"]'),
    refresh = panel.locator("[data-mqtt-refresh]"),
    form = panel.locator("form");
  const field = (k: string) => form.locator('[name="' + k + '"]');
  const send = async (action = "test") => {
    await field("password").fill("synthetic-login");
    await form.locator('[value="' + action + '"]').click();
  };
  await expect(panel.locator("[data-mqtt=online]")).toBeVisible();
  await expect(panel).toContainText("lab/b5/status");
  await edit.click();
  await field("broker").fill("mqtts://second.example.test:8883");
  await send();
  await expect(form.getByRole("alert")).toContainText("credentials");
  await expect(field("password")).toHaveValue("");
  await field("broker").fill(settings.broker);
  await field("key").fill("synthetic-secret-marker");
  await send("save");
  await expect(field("key")).toHaveValue("");
  await field("topic_prefix").fill("homeassistant/other");
  await send();
  await expect(form.getByRole("alert")).toContainText("prefix");
  expect(writes).toBe(0);
  await field("topic_prefix").fill("lab/alternate");
  await send();
  await expect(form.getByRole("alert")).toContainText("Connection failed");
  await send();
  await expect(form.getByRole("status")).toContainText("Connection verified");
  await expect(panel).toContainText("lab/b5/status");
  expect(writes).toBe(2);
  const before = reads;
  await send("save");
  await expect(panel).toContainText("Profile saved");
  await expect(panel).toContainText("lab/alternate/status");
  await expect(panel.locator("[data-mqtt=connecting]")).toContainText(
    "No publication confirmed",
  );
  expect(reads).toBeGreaterThan(before);
  await edit.click();
  for (const k of ["username", "key", "password"])
    await expect(field(k)).toHaveValue("");
  await field("username").fill("synthetic-secret-marker");
  version++;
  await refresh.click();
  await expect(form).toContainText("Settings changed");
  await expect(field("username")).toHaveValue("");
  await expect(form.locator('[value="test"]')).toBeDisabled();
  await form.getByRole("button", { name: "Cancel" }).click();
  await edit.click();
  await send("save");
  await expect(form).toContainText("Service result unknown");
  await expect(form.locator('[value="save"]')).toBeDisabled();
  await form.getByRole("button", { name: "Cancel" }).click();
  mode = "publish_failed";
  await refresh.click();
  await expect(panel.locator("[data-mqtt=publish_failed]")).toBeVisible();
  fail = true;
  await refresh.click();
  await expect(edit).toBeDisabled();
  fail = false;
  mode = "online";
  await refresh.click();
  await expect(edit).toBeEnabled();
  await page.locator(".locale-control select").selectOption("ru");
  for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
    await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("mqtt-ru-" + width + ".png"),
      });
    await edit.click();
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    await form.getByRole("button", { name: "Отмена" }).click();
  }
  await edit.click();
  manual = true;
  await refresh.click();
  await expect(panel).toContainText("ручная конфигурация");
  await expect(panel.locator("form,[data-edit],[data-mqtt]")).toHaveCount(0);
  expect(writes).toBe(4);
  expect(
    await page.evaluate(() =>
      JSON.stringify([
        history.state,
        location.href,
        localStorage,
        sessionStorage,
      ]),
    ),
  ).not.toContain("synthetic-secret-marker");
}
