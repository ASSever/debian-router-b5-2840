import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkDDNS({ page }: { page: Page }, info: TestInfo) {
  const endpoint = "/api/ddns",
    url = "https://provider.example.test/nic/update";
  const entry = {
    id: "home",
    enabled: true,
    device: "enp1s0",
    record: "home.example.test",
    provider: "dual",
    type: "AAAA",
    configured: true,
    interface: "enp1s0",
    address_url: "",
    allow_private: false,
    interval_seconds: 60,
    endpoint: url,
    status: { result: "pending", checked_at: "0001-01-01T00:00:00Z" },
  };
  let version = 1,
    manual = false,
    writes = 0,
    reads = 0,
    fail = false;
  let rows = [entry];
  const state = () => ({ revision: String(version).repeat(32), rows, manual });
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
    if (path !== endpoint) return send({}, 404);
    if (req.method() === "GET") {
      reads++;
      if (fail) return send({}, 503);
      return send(state());
    }
    expect(req.method()).toBe("PUT");
    writes++;
    const { change, confirm } = req.postDataJSON();
    expect(confirm).toBe(true);
    expect(change.revision).toBe(state().revision);
    expect(change.credentials).toBeUndefined();
    expect(change.profile.id).toBe("home");
    version++;
    rows = [{ ...entry, ...change.profile }];
    if (writes === 2) return route.abort("timedout");
    return send(state());
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/ddns");
  const panel = page.locator('[aria-label="DDNS"]'),
    row = panel.locator('[data-ddns="home"]'),
    form = panel.locator("form");
  const edit = row.getByRole("button", { name: "Edit" }),
    refresh = panel.locator("[data-ddns-refresh]");
  const field = (key: string) => form.locator('[name="' + key + '"]');
  const submit = async () => {
    await field("password").fill("synthetic-login");
    await form.locator('[type="submit"]').click();
  };
  await expect(row).toBeVisible();
  await expect(row).toContainText("pending");
  await expect(row).toContainText("Provider result");
  await edit.click();
  await field("endpoint").fill("https://other.example.test/nic/update");
  await submit();
  await expect(form.getByRole("alert")).toContainText("credentials");
  await expect(field("password")).toHaveValue("");
  await field("endpoint").fill(url);
  await field("username").fill("synthetic");
  await submit();
  await expect(form.getByRole("alert")).toContainText("credentials");
  await expect(field("username")).toHaveValue("");
  await field("provider").selectOption("dyndns2");
  await submit();
  await expect(form.getByRole("alert")).toContainText("DynDNS2");
  expect(writes).toBe(0);
  await field("provider").selectOption("dual");
  await field("interval").fill("120");
  const initial = reads;
  await submit();
  await expect(panel).toContainText("Profile saved");
  await expect(row).toContainText("pending");
  expect(reads).toBeGreaterThan(initial);
  await edit.click();
  for (const key of ["username", "key", "password"])
    await expect(field(key)).toHaveValue("");
  await field("key").fill("synthetic-secret-marker");
  version++;
  await refresh.click();
  await expect(form).toContainText("Settings changed");
  await expect(field("key")).toHaveValue("");
  await expect(form.locator('[type="submit"]')).toBeDisabled();
  await form.getByRole("button", { name: "Cancel" }).click();
  await edit.click();
  await field("interval").fill("180");
  await submit();
  await expect(panel).toContainText("Service result unknown");
  await expect(form.locator('[type="submit"]')).toBeDisabled();
  await form.getByRole("button", { name: "Cancel" }).click();
  expect(writes).toBe(2);
  rows = Array.from({ length: 6 }, (_, i) => ({
    ...entry,
    id: i ? "test-" + i : "home",
    record: i ? "host" + i + ".example.test" : entry.record,
    status: {
      result: "error",
      error: i ? "provider_transport_error" : "provider_rejected",
      checked_at: "2026-12-01T02:03:04Z",
      published_address: "2001:db8::1",
      updated_at: "2026-11-11T00:00:00Z",
    },
  }));
  await refresh.click();
  await expect(panel.locator("[data-ddns]")).toHaveCount(6);
  await expect(panel.locator("[data-add]")).toHaveCount(0);
  await expect(row).toContainText("2001:db8::1");
  await expect(row).toContainText("provider_rejected");
  fail = true;
  await refresh.click();
  await expect(edit).toBeDisabled();
  fail = false;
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
        path: info.outputPath("ddns-ru-" + width + ".png"),
      });
  }
  manual = true;
  rows = [];
  await refresh.click();
  await expect(panel).toContainText("ручная конфигурация");
  await expect(panel.locator("form,[data-add],[data-ddns]")).toHaveCount(0);
  expect(writes).toBe(2);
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
