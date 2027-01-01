import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkDiagnostics(
  { page }: { page: Page },
  info: TestInfo,
) {
  const wan = "/api/network/wan/",
    probe = "/api/diagnostics/probe",
    serial = "/api/diagnostics/rs232";
  const ip = { addresses: [], gateways: [], dns: [], default_route: false };
  const status = {
    observed_at: new Date().toISOString(),
    protocol: "dhcp",
    state: "leased",
    carrier: true,
    speed_mbps: 1000,
    physical_device: "enp1s0",
    effective_device: "enp1s0",
    ipv4: {
      ...ip,
      addresses: ["192.0.2.3/24"],
      gateways: ["192.0.2.1"],
      dns: ["192.0.2.1"],
      default_route: true,
    },
    ipv6: ip,
    ipv4_scope: "special",
    internet: "unknown",
    public_ipv4_status: "unknown",
  };
  const target = {
    path: "lan",
    address: "192.0.2.7",
    query: "router.example.test",
    port: 8080,
  };
  const writes: string[] = [];
  let targets = 0,
    ports = 0;
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      url = new URL(req.url()),
      path = url.pathname,
      post = req.method() === "POST";
    if (req.method() !== "GET") writes.push(path + url.search);
    const send = (json: unknown, status = 200) =>
      route.fulfill({ json, status });
    if (path === "/api/auth/session")
      return send({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return send({
        server_time: new Date().toISOString(),
        can_confirm: false,
        transaction: null,
      });
    if (path === wan + "status") return send(status);
    if (path === wan + "diagnostic" && post)
      return send({
        ...status,
        internet: "down",
        result: "dns_failed",
        checks: [
          { name: "link", status: "ok" },
          { name: "dns", status: "failed" },
          { name: "tcp", status: "unverified" },
        ],
      });
    if (path === serial && !post)
      return send(++ports === 1 ? {} : { ports: "broken" });
    if (path === probe) {
      if (!post) return send(++targets === 1 ? [] : [target]);
      const operation = req.postDataJSON().operation;
      expect(req.postDataJSON()).toEqual({ operation, target });
      return send({
        state: operation === "tcp" ? "transport_failed" : "dns_failed",
        duration_ms: 25,
        device: "lan0",
        lines: [],
      });
    }
    return send({}, 503);
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/diagnostics");
  const net = page.locator("[data-probe-panel]");
  await expect(net).toContainText(
    "No matching endpoint in the server allowlist.",
    { timeout: 3000 },
  );
  await expect(net.locator("[data-probe-start]")).toBeDisabled();
  await net.getByRole("button", { name: "Refresh targets" }).click();
  const jump = page.locator(".check-sources");
  for (const id of [
    "wan-observation",
    "wan-test",
    "probe-tools",
    "serial-tools",
  ]) {
    await jump.locator('[aria-controls="' + id + '"]').click();
    await expect(page.locator("#" + id)).toBeFocused();
    await page
      .locator("#" + id)
      .getByRole("button", { name: "Back to checks" })
      .last()
      .click();
    await expect(jump).toBeFocused();
  }
  expect(writes).toEqual([]);
  const uart = page.locator("#serial-tools");
  await expect(uart).toContainText("No hardware UARTs detected.");
  await expect(uart.locator("fieldset")).toHaveCount(0);
  await uart.getByRole("button", { name: "Refresh ports" }).click();
  await expect(uart).toContainText("Unable to read serial ports.");
  await expect(uart).not.toContainText("No hardware UARTs detected.");
  const manual = page.locator("#wan-test");
  await manual.getByRole("button", { name: "Run WAN diagnostics" }).click();
  await expect(manual).toContainText("WAN DNS resolution failed");
  await expect(page.locator("#wan-observation")).toContainText("Link detected");
  const choose = net.locator("select[name=probe-operation]");
  for (const [operation, state] of [
    ["dns_a", "dns_failed"],
    ["tcp", "transport_failed"],
  ]) {
    await choose.selectOption(operation);
    await expect(net.locator("[data-probe-state]")).toHaveCount(0);
    await net.locator("[data-probe-start]").click();
    await expect(net.locator("[data-probe-state]")).toHaveAttribute(
      "data-probe-state",
      state,
    );
    await expect(net.locator("time")).toBeVisible();
  }
  expect(writes).toEqual([wan + "diagnostic", probe, probe]);
  await page.locator(".locale-control select").selectOption("ru");
  for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
    await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
    await jump.locator('[aria-controls="wan-test"]').click();
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
    if (info.project.name === "chromium" && [390, 1440].includes(width))
      await page.screenshot({
        path: info.outputPath("diagnostics-ru-" + width + ".png"),
      });
  }
  expect(writes).toHaveLength(3);
  await jump.locator('a[href="/internet"]').click();
  await expect(page).toHaveURL(/\/internet$/);
}
