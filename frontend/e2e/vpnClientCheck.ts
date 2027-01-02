import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function vpnClientCheck({ page }: { page: Page }, info: TestInfo) {
  page.setDefaultTimeout(7500);
  const panel = page.locator(".vpn-panel"),
    importer = panel.locator(".vpn-import"),
    dialog = panel.locator("dialog[open]");
  const reload = panel.locator("button.refresh-button");
  const calls: string[] = [];
  const selection = {
    mac: "02:00:00:00:01:02",
    ipv4: "192.0.2.100",
    ipv6: "",
    mode: "kill",
  };
  const profile = {
    selected: selection,
    tunnel4: "10.77.0.2",
    tunnel6: "",
    dns: "10.77.0.1",
    endpoint: "198.51.100.1:51828",
    keepalive: 0,
    allowed_ips: "0.0.0.0/0",
  };
  const preview = {
    profile,
    preshared_key_set: false,
    resolver_required: false,
    runtime_format: true,
  };
  const revision = "a".repeat(64);
  const marker = "test-only-fixture";
  let blocked = false;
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
    if (!url.startsWith("/api/vpn/")) return reply({}, 404);
    const op = url.slice("/api/vpn/".length);
    calls.push(r.method() + " " + op);
    if (op === "status")
      return reply({
        revision,
        observed_at: "2026-01-01T10:00:00Z",
        restricted: false,
        startup: { mode: "off", role: "" },
        server: {
          revision: "initial",
          active: false,
          stale: false,
          kernel: true,
          wireguard_tools: true,
          peers: [],
        },
        client: {
          revision: blocked ? "locked" : "initial",
          active: false,
          stale: false,
          kill_switch: blocked ? "blocked" : "off",
          profile: blocked ? profile : undefined,
          preshared_key_set: false,
          handshake_age_seconds: null,
          rx: 0,
          tx: 0,
          probe: "not_run",
          resolver: profile.dns,
          dns_source: "profile",
          ipv6_policy: "blocked",
        },
      });
    const q = r.postDataJSON();
    if (op === "check") {
      expect(q).toEqual({ action: "client-check", selection, config: marker });
      return reply(preview);
    }
    if (op === "cancel") {
      expect(q).toEqual({ ticket: "test" });
      return route.fulfill({ status: 204 });
    }
    if (op === "prepare") {
      if (blocked)
        expect(q).toEqual({
          action: "client-unprotect",
          confirm_direct: true,
          revision,
        });
      else
        expect(q).toEqual({
          action: "client-import",
          revision,
          selection,
          config: marker,
        });
      return reply({
        action: q.action,
        revision,
        ticket: "test",
        expires_seconds: 60,
        preview: blocked ? undefined : preview,
      });
    }
    if (op === "apply") {
      expect(q).toEqual({
        ticket: "test",
        revision,
        action: "client-unprotect",
        confirm_direct: true,
        confirm: true,
        password: "fixture",
      });
      return reply({ error: "vpn_changed" }, 409);
    }
    return reply({}, 404);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/vpn");
  await expect(reload).toBeVisible();
  expect(calls).toEqual([]);
  await reload.press("Enter");
  const file = importer.locator("input[type=file]");
  await file.setInputFiles({
    name: "sample.conf",
    mimeType: "text/plain",
    buffer: Buffer.from(marker),
  });
  await importer.locator("[name=mac]").fill(selection.mac);
  const address = importer.locator("[name=ipv4]");
  await address.fill(selection.ipv4);
  const check = importer.locator("[data-stage=check]"),
    prepare = importer.locator("[data-stage=prepare]");
  await check.press("Enter");
  await expect(importer.locator(".vpn-file-result")).toBeFocused();
  expect(calls).toEqual(["GET status", "POST check"]);
  await address.fill("192.0.2.101");
  await expect(prepare).toHaveCount(0);
  await address.fill(selection.ipv4);
  await check.click();
  await prepare.press("Enter");
  await expect(dialog.locator("[role=timer]")).toBeVisible();
  await expect(file).toHaveValue("");
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(check).toBeFocused();
  await expect.poll(() => calls.slice(-1)).toEqual(["POST cancel"]);
  blocked = true;
  await reload.click();
  await expect(panel.locator("[data-guard=blocked]")).toBeVisible();
  await expect(file).toBeDisabled();
  await panel.locator(".vpn-sections button").nth(3).press("Enter");
  await expect(panel.locator("#wg-start")).toBeFocused();
  const release = panel.locator("[data-action=client-unprotect]");
  const targets = () =>
    expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
  for (const lang of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(lang);
    if (lang === "ru")
      await expect(panel.locator("[data-guard]")).toHaveText(
        "Прямой выход заблокирован",
      );
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await panel
        .locator(".vpn-sections")
        .evaluate((e) =>
          e.scrollIntoView({ block: "start", behavior: "instant" }),
        );
      await targets();
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      ) {
        await page.screenshot({
          path: info.outputPath("vpn-client-" + width + ".png"),
        });
      }
    }
  }
  await page.setViewportSize({ width: 360, height: 780 });
  await release.press("Enter");
  await expect(dialog.locator(".vpn-danger")).toBeVisible();
  await targets();
  await dialog.locator("[name=password]").fill("fixture");
  await dialog.locator("[type=submit]").click();
  await expect(dialog.getByRole("checkbox")).toBeFocused();
  await dialog.getByRole("checkbox").check();
  await dialog.locator("[type=submit]").click();
  await expect(panel.getByRole("alert")).toBeFocused();
  await expect(release).toHaveCount(0);
  await page.waitForTimeout(1250);
  expect(calls).toEqual([
    "GET status",
    "POST check",
    "POST check",
    "POST prepare",
    "POST cancel",
    "GET status",
    "POST prepare",
    "POST apply",
  ]);
  expect(
    await page.evaluate(() =>
      JSON.stringify([
        history.state,
        sessionStorage,
        localStorage,
        document.body.innerHTML,
      ]),
    ),
  ).not.toContain(marker);
}
