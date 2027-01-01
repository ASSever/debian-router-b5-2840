import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkLanDNS({ page }: { page: Page }, info: TestInfo) {
  page.setDefaultTimeout(7500);
  const path = "/api/network/lan/dns";
  let config = {
    primary: "192.0.2.53",
    backup: "",
    router_only: false,
    records: [],
    resolver: {
      transport: "dot",
      fallback: "closed",
      hostname: "dns.example.test",
      dnssec: true,
    },
  };
  let revision = "a".repeat(64),
    fault = "",
    pending = false,
    reads = 0;
  const writes: string[] = [];
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      url = new URL(req.url()).pathname;
    const ok = (json: unknown, status = 200) => route.fulfill({ status, json });
    if (req.method() !== "GET") writes.push(req.method() + " " + url);
    if (url === "/api/auth/session")
      return ok({ authenticated: true, must_change_password: false });
    if (url === "/api/network/transaction")
      return ok({
        transaction: pending
          ? {
              kind: "lan-dns",
              stage: "pending",
              id: "a".repeat(32),
              deadline: new Date(Date.now() + 300000).toISOString(),
            }
          : null,
        can_confirm: false,
        server_time: new Date().toISOString(),
      });
    if (url === path && req.method() === "GET") {
      reads++;
      if (fault === "unavailable") return ok({}, 503);
      return ok({
        managed: true,
        revision,
        config,
        health: "primary",
        blocked: 5,
        forwarded: 17,
      });
    }
    if (url === path + "/list-preview") {
      expect(req.postDataJSON()).toEqual({
        url: "https://lists.example.test/block",
        sha256: "f".repeat(64),
      });
      if (fault === "list") return ok({ names: [null] });
      return ok({ names: ["deny.test", "ads.test"] });
    }
    if (url === path + "/probe") {
      expect(req.postDataJSON()).toEqual({
        name: "service.example.test",
        revision,
      });
      return ok({ validation: "insecure" });
    }
    if (url === path + "/clear-cache") return route.fulfill({ status: 204 });
    if (url === path && req.method() === "PUT") {
      const data = req.postDataJSON();
      expect(data.revision).toBe(revision);
      if (fault === "lost") return route.abort();
      if (fault === "conflict") {
        revision = "c".repeat(64);
        config = { ...config, primary: "192.0.2.56" };
        return ok({ error: "lan_dns_conflict" }, 409);
      }
      expect(data.resolver).toMatchObject({
        transport: "doh",
        fallback: "closed",
        hostname: "dns.example.test",
        dnssec: true,
        filter: {
          block: ["deny.test", "ads.test"],
          allow: ["ok.deny.test"],
          scopes: [],
        },
      });
      expect(data.backup).toBe("");
      delete data.revision;
      config = data;
      revision = "b".repeat(64);
      return route.fulfill({ status: 204 });
    }
    return ok({}, 404);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/lan");
  const section = page.locator("#lan-dns");
  const button = (name: string) =>
    section.getByRole("button", { name, exact: true });
  const mode = section.getByRole("combobox", {
    name: "Forwarding mode",
    exact: true,
  });
  const policy = section.locator("#dns-fallback"),
    backup = section.locator("#dns-backup"),
    primary = section.locator("#dns-primary");
  const save = button("Save DNS settings"),
    reload = button("Refresh DNS settings");
  const ready = () =>
    expect(section.locator("[data-read]")).toHaveAttribute(
      "data-read",
      "ready",
    );
  await ready();
  await expect(section.locator(".dns-facts")).toContainText("5 / 17");
  await expect(save).toBeDisabled();
  await mode.selectOption("");
  await expect(section).toContainText("removes resolver filters");
  await expect(save).toBeDisabled();
  await section
    .getByLabel("I have checked the DNS protections that will be disabled.")
    .check();
  await expect(save).toBeEnabled();
  await primary.fill("192.0.2.57");
  await expect(save).toBeDisabled();
  await button("Discard DNS draft").click();
  await policy.selectOption("plaintext");
  await expect(section).toContainText("in clear text");
  await backup.fill("192.0.2.53");
  await save.focus();
  await page.keyboard.press("Enter");
  await expect(backup).toBeFocused();
  await expect(backup).toHaveAccessibleDescription(/different numeric/);
  await backup.fill("192.0.2.54");
  await mode.selectOption("doh");
  await expect(backup).toHaveCount(0);
  await expect(policy).toHaveValue("closed");
  await section.getByLabel("Apply lists on save").check();
  const block = section.locator("#dns-block");
  await block.fill("original.test");
  await reload.click();
  await ready();
  await expect(block).toHaveValue("original.test");
  await section.locator("summary").click();
  const source = section.getByLabel("HTTPS source"),
    digest = section.getByLabel("SHA-256", { exact: true }),
    load = button("Load for review");
  await source.fill("https://lists.example.test/block?extra");
  await digest.fill("f".repeat(64));
  await expect(load).toBeDisabled();
  await expect(save).toBeDisabled();
  expect(writes).toEqual([]);
  await source.fill("https://lists.example.test/block");
  fault = "list";
  await load.click();
  await expect(section).toContainText("Check the HTTPS source");
  await expect(block).toHaveValue("original.test");
  fault = "";
  await load.click();
  await expect(section.getByLabel("Verified list")).toHaveValue(
    "deny.test\nads.test",
  );
  await expect(block).toHaveValue("original.test");
  await button("Replace draft list").click();
  await expect(block).toHaveValue("deny.test\nads.test");
  await section.locator("#dns-allow").fill("ok.deny.test");
  await section.locator("#dns-allow").blur();
  const groups = section.locator(".dns-group");
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru")
      await expect(section).toContainText("Сохранённый режим пересылки");
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      for (const [part, target] of [
        ["mode", section],
        ["filter", groups.nth(1)],
      ] as const) {
        await target.evaluate((e) => e.scrollIntoView({ block: "start" }));
        await expect
          .poll(() => page.evaluate(measureTargets))
          .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
        if (
          info.project.name === "chromium" &&
          language === "ru" &&
          [390, 1440].includes(width)
        )
          await page.screenshot({
            path: info.outputPath("dns-" + part + "-" + width + ".png"),
          });
      }
    }
  }
  await expect(mode).toHaveValue("doh");
  await section
    .getByLabel(/Check a DNS name using/)
    .fill("service.example.test");
  await button("Check DNSSEC").click();
  await expect(section.locator("output")).toHaveText("insecure");
  await button("Clear DNS cache").click();
  await expect(section).toContainText("DNS cache cleared.");
  await expect(block).toHaveValue("deny.test\nads.test");
  await save.click();
  await expect(section).toContainText("LAN DNS settings saved.");
  await expect(save).toBeDisabled();
  expect(writes).toEqual([
    "POST " + path + "/list-preview",
    "POST " + path + "/list-preview",
    "POST " + path + "/probe",
    "POST " + path + "/clear-cache",
    "PUT " + path,
  ]);
  await primary.fill("192.0.2.55");
  const before = reads;
  fault = "lost";
  await save.click();
  await expect(section).toContainText("DNS result unknown");
  await expect.poll(() => reads).toBeGreaterThan(before);
  await ready();
  await expect(primary).toHaveValue("192.0.2.55");
  expect(writes.length).toBe(6);
  fault = "unavailable";
  await reload.click();
  await expect(section).toContainText("out of date");
  await expect(save).toBeDisabled();
  fault = "";
  await reload.click();
  await ready();
  pending = true;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(section).toContainText("stable network operation");
  await expect(save).toBeDisabled();
  await expect(button("Clear DNS cache")).toBeDisabled();
  await expect(
    section.getByRole("button", { name: /confirm|rollback/i }),
  ).toHaveCount(0);
  pending = false;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(save).toBeEnabled();
  fault = "conflict";
  await save.click();
  await expect(section).toContainText("DNS changed elsewhere");
  await expect(primary).toHaveValue("192.0.2.55");
  await expect(save).toBeDisabled();
  await button("Discard DNS draft").click();
  await expect(primary).toHaveValue("192.0.2.56");
  expect(writes.length).toBe(7);
}
