import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkWanLine({ page }: { page: Page }, info: TestInfo) {
  let revision = 10,
    lineReads = 0,
    sessionReads = 0,
    allowed = false,
    malformed = false,
    sessionFailed = false;
  const endpoint = "/api/network/wan/";
  const writes: string[] = [];
  const marker = "test-" + Date.now();
  const ip = { addresses: [], gateways: [], dns: [], default_route: false };
  await page.route("**/api/**", (route) => {
    const request = route.request(),
      path = new URL(request.url()).pathname;
    if (request.method() !== "GET") {
      writes.push(path);
      if (path === endpoint + "pppoe") {
        expect(request.postDataJSON()).toEqual({
          username: "fixture",
          revision,
          password: marker,
          mtu: 1400,
        });
        return route.abort("connectionreset");
      }
      return route.fulfill({
        status: 409,
        json: { error: "dhcp_wan_revision_conflict" },
      });
    }
    if (path === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (path === "/api/network/transaction")
      return route.fulfill({
        json: {
          transaction: null,
          server_time: new Date().toISOString(),
          can_confirm: false,
        },
      });
    if (path === endpoint + "profile")
      return route.fulfill({
        json: {
          protocol: "dhcp",
          revision,
          state: "leased",
          physical_device: "wan0",
          physical_carrier: true,
          can_switch_ipv4: true,
          ipv4: ip,
          ipv6: ip,
          mtu: 1440,
        },
      });
    if (path === endpoint + "line") {
      lineReads++;
      return route.fulfill({
        json: {
          protocol: "dhcp",
          interface: "wan0",
          revision,
          can_apply: allowed,
          config: {
            mtu: 1440,
            vlan_id: 0,
            priority: malformed ? 2 : 0,
            mac: "",
          },
        },
      });
    }
    if (path === endpoint + "pppoe") {
      sessionReads++;
      if (sessionFailed)
        return route.fulfill({ status: 503, json: { error: "temporary" } });
      return route.fulfill({
        json: { state: "disconnected", configured: false, interface: "ppp0" },
      });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/internet");
  const line = page.locator(".wan-line"),
    session = page.locator(".wan-pppoe");
  const vlan = line.getByLabel("VLAN ID"),
    pcp = line.getByLabel("VLAN egress priority (PCP)"),
    mac = line.getByLabel("MAC clone");
  const password = session.getByLabel("PPPoE password"),
    login = session.getByLabel("PPPoE login");
  const apply = session.getByRole("button", {
    name: "Apply temporarily",
    exact: true,
  });
  const refresh = line.getByRole("button", { name: "Refresh WAN line" });
  const submit = line.getByRole("button", {
    name: "Apply line settings temporarily",
  });
  await expect(line).toContainText("routed IPv6");
  await expect(session).toContainText("Disconnected");
  expect(lineReads).toBe(1);
  await expect(vlan).toBeDisabled();
  await expect(apply).toBeDisabled();
  allowed = true;
  await refresh.click();
  await expect(vlan).toBeEnabled();
  await expect(pcp).toBeDisabled();
  await vlan.fill("42");
  await pcp.fill("7");
  await vlan.fill("");
  await expect(pcp).toHaveValue("0");
  await vlan.fill("43");
  await mac.fill("01:00:00:00:00:01");
  await expect(mac).toHaveAttribute("aria-invalid", "true");
  await expect(submit).toBeDisabled();
  await mac.fill("02:00:00:00:00:01");
  await expect(submit).toBeEnabled();
  for (const language of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(language);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        language === "ru" &&
        info.project.name === "chromium" &&
        [390, 1440].includes(width)
      ) {
        for (const [name, card] of [
          ["line", line],
          ["account", session],
        ] as const) {
          await card.evaluate((e) => e.scrollIntoView({ block: "start" }));
          await page.screenshot({
            path: info.outputPath(name + "-ru-" + width + ".png"),
          });
        }
      }
    }
  }
  await page.locator(".locale-control select").selectOption("en");
  await login.fill("fixture");
  await password.fill(marker);
  await expect(password).toHaveAttribute("type", "password");
  const mtu = session.getByLabel("PPPoE MTU");
  await mtu.fill("1433");
  await expect(apply).toBeDisabled();
  await mtu.fill("1400");
  await expect(apply).toBeEnabled();
  malformed = true;
  await refresh.click();
  await expect(line.getByRole("alert")).toBeVisible();
  await expect(apply).toBeDisabled();
  await expect(vlan).toHaveValue("43");
  malformed = false;
  await refresh.click();
  await expect(apply).toBeEnabled();
  sessionFailed = true;
  await session.getByRole("button", { name: "Refresh PPPoE" }).click();
  await expect(session.getByRole("alert")).toContainText("unavailable");
  await expect(apply).toBeDisabled();
  sessionFailed = false;
  await session.getByRole("button", { name: "Refresh PPPoE" }).click();
  await expect(apply).toBeEnabled();
  revision++;
  await page.getByRole("button", { name: "Refresh WAN profile" }).click();
  await expect(session).toContainText("WAN profile changed");
  await expect(password).toHaveValue("");
  await expect(login).toHaveValue("fixture");
  await expect(apply).toBeDisabled();
  await expect(vlan).toHaveValue("43");
  await expect(submit).toBeDisabled();
  await line.getByRole("button", { name: "Discard line edits" }).click();
  await session.getByRole("button", { name: "Discard account edits" }).click();
  await expect(vlan).toHaveValue("");
  await expect(login).toHaveValue("");
  expect(writes).toEqual([]);
  await login.fill("fixture");
  await password.fill(marker);
  await mtu.fill("1400");
  await apply.click();
  await expect(session).toContainText("response was lost");
  await expect(password).toHaveValue("");
  expect(
    await page.evaluate(() =>
      JSON.stringify([
        localStorage,
        sessionStorage,
        history.state,
        location.href,
        document.body.innerText,
      ]),
    ),
  ).not.toContain(marker);
  await expect(vlan).toBeEnabled();
  await page.clock.install();
  const hide = (value: boolean) =>
    page.evaluate((h) => {
      Object.defineProperty(document, "hidden", {
        configurable: true,
        value: h,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    }, value);
  await hide(true);
  const counts = [lineReads, sessionReads];
  await page.clock.fastForward(25000);
  expect([lineReads, sessionReads]).toEqual(counts);
  await hide(false);
  await expect(vlan).toBeEnabled();
  await expect(session).toContainText("Disconnected");
  expect(writes).toEqual([endpoint + "pppoe"]);
}
