import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkFirewallRules(
  { page }: { page: Page },
  info: TestInfo,
) {
  page.setDefaultTimeout(7500);
  const path = "/api/network/firewall",
    id = "1".repeat(32);
  let revision = "a".repeat(64),
    fault = "",
    pending = false,
    reads = 0;
  const writes: string[] = [];
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      url = new URL(r.url()).pathname;
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    const deadline = new Date(Date.now() + 110000).toISOString();
    if (r.method() !== "GET") writes.push(r.method() + " " + url);
    if (url === "/api/auth/session")
      return reply({ authenticated: true, must_change_password: false });
    if (url === "/api/network/transaction")
      return reply({
        transaction: pending
          ? { kind: "firewall-rules", id, deadline, stage: "pending" }
          : null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (url === path)
      return reply({
        enabled: true,
        wan: "uplink",
        pending: pending
          ? { transaction_id: id, expires_at: deadline }
          : undefined,
      });
    if (url === path + "/rollback") {
      expect(r.postDataJSON()).toEqual({ transaction_id: id });
      pending = false;
      fault = "";
      return reply({ status: "rolled_back" });
    }
    if (url !== path + "/rules") return reply({}, 404);
    if (r.method() === "PUT") {
      expect(r.postDataJSON().revision).toBe(revision);
      if (fault === "conflict") {
        revision = "b".repeat(64);
        return reply({ error: "firewall_rules_revision_conflict" }, 409);
      }
      if (fault === "invalid") return reply({}, 200);
      pending = true;
      fault = "read";
      return route.abort();
    }
    reads++;
    if (fault === "read") return reply({}, 503);
    return reply({
      policy_editable: true,
      rules: {
        revision,
        allow: [],
        block: [],
        policy: [
          {
            enabled: true,
            source_zone: "lan",
            destination_zone: "wan",
            protocol: "any",
            family: "ipv4",
            action: "drop",
          },
        ],
        devices: [{ zone: "lan", mac: "02:00:00:00:00:01", action: "block" }],
        forwards: [
          {
            name: "long".repeat(8),
            protocol: "tcp+udp",
            wan_port: 4400,
            wan_end: 4405,
            lan_address: "192.0.2.9",
            lan_port: 4500,
          },
        ],
      },
      counters: { forward_tcp_udp_4400: { bytes: "347", packets: "14" } },
    });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/firewall");
  const area = page.locator("#firewall-review");
  const b = (name: string) => area.getByRole("button", { name, exact: true });
  const table = area.locator(".rule-book"),
    field = (key: string) => area.locator('[data-editor="' + key + '"]'),
    row = (key: string) => table.locator('[data-rule="' + key + '"]');
  const submit = b("Apply firewall rules temporarily");
  await expect(submit).toBeEnabled();
  await expect(table.locator("tbody tr")).toHaveCount(4);
  await row("forward-0").focus();
  await page.keyboard.press("Enter");
  await expect(field("forward-0")).toBeFocused();
  await expect(field("forward-0")).toContainText("14 packets");
  await field("forward-0").getByLabel("LAN IPv4 address").fill("192.0.2.115");
  await expect(field("forward-0")).not.toContainText("14 packets");
  await b("Back to selected rule").click();
  await expect(row("forward-0")).toBeFocused();
  await row("device-0").click();
  await field("device-0").getByLabel("Use a weekly schedule").check();
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru") await expect(table).toContainText("Правило");
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      for (const [name, target] of [
        ["book", table],
        ["device", field("device-0")],
      ] as const) {
        await target.evaluate((e) => e.scrollIntoView({ block: "start" }));
        await expect
          .poll(() => page.evaluate(measureTargets))
          .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
        if (
          info.project.name === "chromium" &&
          language === "ru" &&
          [390, 1440].includes(width)
        ) {
          await target.evaluate((e) =>
            e.scrollIntoView({ block: "start", behavior: "instant" }),
          );
          await page.screenshot({
            path: info.outputPath("rules-" + name + "-" + width + ".png"),
          });
        }
      }
    }
  }
  await expect(field("device-0").getByLabel("Monday")).toBeChecked();
  await b("Add inter-zone rule").click();
  await field("policy-1").getByLabel("Rule comment").fill("moved");
  await b("Move up").click();
  await expect(field("policy-0").getByLabel("Rule comment")).toHaveValue(
    "moved",
  );
  await field("policy-0").getByText("Remove", { exact: true }).click();
  await b("Add port forward").click();
  await row("acl").click();
  await submit.click();
  const f = field("forward-1"),
    port = f.getByRole("spinbutton", { name: /^WAN port/ });
  await expect(port).toBeFocused();
  await port.fill("4405");
  await expect(area.getByRole("alert")).toContainText("TCP 4405");
  await expect(submit).toBeDisabled();
  await f.getByText("Remove", { exact: true }).click();
  await expect(table).toHaveText(/192\.0\.2\.115/);
  expect(reads).toBe(1);
  expect(writes).toEqual([]);
  fault = "conflict";
  await submit.click();
  await expect(area.getByText(/Server revision/)).toContainText("b".repeat(64));
  await expect(submit).toBeDisabled();
  await expect(table).toContainText("192.0.2.115");
  const discard = b("Discard draft and reload rules");
  await discard.click();
  await expect(table).toContainText("192.0.2.9");
  fault = "invalid";
  await submit.click();
  await expect(discard).toBeEnabled();
  await expect(submit).toBeDisabled();
  await discard.click();
  fault = "lost";
  await submit.click();
  await expect(b("Restore previous firewall")).toBeEnabled();
  await expect(b("Confirm firewall")).toBeDisabled();
  await b("Reload firewall rules").click();
  await expect(b("Confirm firewall")).toBeDisabled();
  await b("Restore previous firewall").click();
  await expect(submit).toBeEnabled();
  expect(writes).toEqual([
    ...Array(3).fill("PUT " + path + "/rules"),
    "POST " + path + "/rollback",
  ]);
}
