import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function vpnServerCheck({ page }: { page: Page }, info: TestInfo) {
  page.setDefaultTimeout(7500);
  const panel = page.locator(".vpn-panel"),
    section = panel.locator("#wg-incoming"),
    reload = panel.locator("button.refresh-button");
  const peers = [
    {
      name: "office",
      allowed_ip: "10.73.0.2/32",
      zone: "lan",
      target: "192.0.2.100",
      rx: 2048,
      tx: 49152,
      handshake_unix: 1767225600,
      exportable: true,
    },
    {
      name: "external-device-12345678",
      allowed_ip: "10.73.0.3/32",
      zone: "wan",
      target: "198.51.100.15",
      rx: 0,
      tx: 0,
      handshake_unix: 0,
      exportable: false,
    },
  ];
  const calls: string[] = [];
  let mode: "ready" | "busy" | "stale" | "blocked" = "ready";
  const revision = "b".repeat(32);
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
        revision: "e".repeat(64),
        observed_at: "2026-01-01T10:00:00Z",
        restricted: false,
        startup: {
          mode: mode === "busy" ? "once" : "off",
          role: mode === "busy" ? "server" : "",
        },
        server: {
          server: { address: "10.73.0.1/24", endpoint: "100.76.10.100:51820" },
          revision: revision + (mode === "busy" ? "-active" : ""),
          active: mode === "busy",
          stale: mode === "stale",
          kernel: true,
          wireguard_tools: true,
          peers,
        },
        client: {
          revision: "initial",
          active: false,
          stale: false,
          kill_switch: mode === "blocked" ? "blocked" : "off",
          preshared_key_set: false,
          handshake_age_seconds: null,
          rx: 0,
          tx: 0,
          probe: "not_run",
          profile:
            mode === "blocked"
              ? {
                  selected: {
                    mac: "02:00:00:00:01:02",
                    ipv4: "192.0.2.100",
                    ipv6: "",
                    mode: "kill",
                  },
                  tunnel4: "10.77.0.2",
                  tunnel6: "",
                  endpoint: "198.51.100.1:51828",
                  keepalive: 0,
                  allowed_ips: "0.0.0.0/0",
                  dns: "10.77.0.1",
                }
              : undefined,
        },
      });
    if (op === "revoke") {
      expect(r.postDataJSON()).toEqual({ revision, name: "office" });
      return reply({ error: "vpn_changed" }, 409);
    }
    return reply({}, 403);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/vpn");
  await expect(reload).toBeVisible();
  expect(calls).toEqual([]);
  await reload.press("Enter");
  const rows = section.locator(".vpn-peer"),
    first = rows.first(),
    issue = first.locator("button").first(),
    revoke = first.locator("button").last();
  const form = section.locator(".wg-enroll");
  const filters = section.locator(".wg-filters"),
    q = filters.locator("input"),
    zone = filters.locator("select");
  await expect(rows).toHaveCount(2);
  await expect(rows.last().locator("button").first()).toBeDisabled();
  await zone.selectOption("wan");
  await expect(first).toContainText("external-device");
  await q.fill("office");
  await expect(rows).toHaveCount(0);
  await zone.selectOption("");
  await expect(rows).toHaveCount(1);
  await q.fill("192.0.2");
  await expect(first).toContainText("office");
  await q.fill("");
  for (const lang of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await filters.evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      ) {
        await expect(panel.locator("canvas,dialog,.wg-export")).toHaveCount(0);
        await page.screenshot({
          path: info.outputPath("vpn-server-" + width + ".png"),
        });
      }
    }
  }
  await issue.press("Enter");
  const dialog = page.locator("dialog[open]");
  await expect(dialog.locator("input[type=password]")).toBeFocused();
  await expect(dialog).toContainText("office");
  await dialog.locator("input").fill("mock-only");
  await page.keyboard.press("Escape");
  await expect(issue).toBeFocused();
  await expect(section.locator("canvas")).toHaveCount(0);
  await form.locator("[name=name]").fill("trial");
  await form.locator("[name=allowed_ip]").fill("10.73.0.7/32");
  await form.locator("[name=target]").fill("198.51.100.47");
  await form.locator("select").selectOption("wan");
  await form.locator("[data-review-peer]").click();
  await expect(dialog).toContainText("WAN");
  await expect(dialog).toContainText("198.51.100.47/32");
  await page.keyboard.press("Escape");
  await expect(form.locator("[name=name]")).toHaveValue("trial");
  await form.locator("[type=reset]").click();
  expect(calls).toEqual(["GET status"]);
  mode = "blocked";
  await reload.click();
  await expect(section.locator('[data-action="enable"]')).toBeDisabled();
  mode = "busy";
  await reload.click();
  await expect(section.locator('[data-action="disable"]')).toBeVisible();
  await expect(form.locator("[data-review-peer]")).toBeDisabled();
  await expect(revoke).toBeDisabled();
  await expect(issue).toBeEnabled();
  mode = "stale";
  await reload.click();
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(issue).toBeDisabled();
  await expect(revoke).toBeDisabled();
  mode = "ready";
  await reload.click();
  await expect(revoke).toBeEnabled();
  await revoke.press("Enter");
  await expect(dialog).toContainText("office");
  await page.keyboard.press("Escape");
  await expect(revoke).toBeFocused();
  await revoke.click();
  await dialog.locator('[data-confirm-peer="revoke"]').click();
  await expect(panel.getByRole("alert")).toBeFocused();
  await expect(section).toHaveCount(0);
  expect(calls).toEqual([...Array(5).fill("GET status"), "POST revoke"]);
  expect(
    await page.evaluate(() =>
      JSON.stringify([
        history.state,
        sessionStorage,
        localStorage,
        document.body.innerHTML,
      ]),
    ),
  ).not.toContain("mock-only");
}
