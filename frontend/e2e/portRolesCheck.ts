import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkPortRoles({ page }: { page: Page }, info: TestInfo) {
  const assignment = { wan: "eth0", lan: "eth1", management: "mgmt0" };
  const candidate = { ...assignment, wan: "eth1", lan: "eth0" };
  const presence = { wan: true, lan: true, management: true };
  let identity = "card-b",
    revision = 7,
    fail = false,
    wrong = false,
    held = false,
    pending = false;
  let dhcp = 0;
  const posts: string[] = [];
  await page.route("**/api/**", async (route) => {
    const request = route.request(),
      url = new URL(request.url()),
      path = url.pathname;
    if (request.method() !== "GET") posts.push(path);
    const binding = {
      wan: "eth1",
      lan: "eth0",
      wan_device_id: identity,
      lan_device_id: "card-a",
    };
    const plan = { binding, current: assignment, candidate, revision };
    switch (path) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/transaction":
        return route.fulfill({
          json: {
            transaction: null,
            server_time: new Date().toISOString(),
            can_confirm: false,
          },
        });
      case "/api/network/interfaces":
        return route.fulfill({
          json: {
            interfaces: ["eth0", "eth1", "mgmt0"].map((name, index) => ({
              name,
              carrier: index !== 1,
              operational_state: index === 1 ? "down" : "up",
              speed_mbps: index === 1 ? null : 1000,
              hardware: {
                kind: index === 2 ? "wifi" : "ethernet",
                presence: "present",
                physical_wan_eligible: index !== 2,
                device_id: ["card-a", identity, "card-c"][index],
                driver: "fixture-driver",
                duplex: "full",
                path: "pci/test/" + name,
              },
            })),
          },
        });
      case "/api/network/dhcp":
        expect(url.search).toBe("?role=wan");
        dhcp++;
        return route.fulfill({
          json: {
            interface: assignment.wan,
            link_state: "up",
            lease_state: "leased",
            addresses: ["192.0.2.9/24"],
            gateway: "192.0.2.1",
            dns: ["192.0.2.53"],
          },
        });
      case "/api/network/roles":
        return route.fulfill({
          status: fail ? 503 : 200,
          json: {
            assignment,
            presence,
            revision,
            lan_held: held,
            pending: pending ? plan : undefined,
          },
        });
      case "/api/network/roles/preview":
        expect(request.postDataJSON()).toEqual({ revision, binding });
        return route.fulfill({
          json: wrong
            ? { ...plan, binding: { ...binding, wan_device_id: "replacement" } }
            : plan,
        });
      case "/api/network/roles/apply":
        return route.fulfill({
          status: 409,
          json: { error: "role_revision_conflict" },
        });
      case "/api/network/roles/resume":
        held = false;
        return route.fulfill({ json: { status: "ok" } });
      default:
        return route.fulfill({ status: 404, json: {} });
    }
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/internet");
  const card = page.locator(".port-card"),
    table = card.locator(".object-browser"),
    lease = card.locator(".port-lease");
  await expect(lease).toContainText("192.0.2.9/24");
  const row = table.getByRole("button", { name: "eth1", exact: true });
  await row.focus();
  await page.keyboard.press("Enter");
  const details = page.locator(".object-details");
  await expect(details).toContainText("fixture-driver");
  await expect(details.locator("input,select,form,textarea")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(row).toBeFocused();
  await table.getByRole("searchbox").fill("eth1");
  await expect(table.locator("tbody tr")).toHaveCount(1);
  await table.getByRole("searchbox").clear();
  expect(dhcp).toBe(1);
  expect(posts).toEqual([]);
  const wan = card.locator("#wan-interface"),
    lan = card.locator("#lan-interface");
  const review = card.getByRole("button", { name: "Review port change" });
  const apply = card.getByRole("button", {
    name: "Apply port assignment temporarily",
  });
  await wan.selectOption("eth1");
  await lan.selectOption("eth1");
  await expect(
    card.getByText("WAN and LAN must use different interfaces."),
  ).toBeVisible();
  await expect(review).toHaveCount(0);
  await lan.selectOption("eth0");
  wrong = true;
  await review.click();
  await expect(
    card.getByText("A selected Ethernet device changed. Refresh the ports."),
  ).toBeVisible();
  await expect(apply).toHaveCount(0);
  wrong = false;
  await review.click();
  await expect(apply).toBeEnabled();
  await apply.click();
  await expect(
    card.getByText(
      "The network revision changed. Review the assignment again.",
    ),
  ).toBeVisible();
  await expect(apply).toHaveCount(0);
  expect(posts.filter((path) => path.endsWith("/apply"))).toHaveLength(1);
  wrong = false;
  await review.click();
  await expect(apply).toBeEnabled();
  identity = "replacement";
  await card.getByRole("button", { name: "Refresh ports" }).click();
  await expect(apply).toHaveCount(0);
  await review.click();
  await expect(apply).toBeEnabled();
  revision++;
  await expect(apply).toHaveCount(0, { timeout: 8500 });
  await review.click();
  await expect(apply).toBeEnabled();
  fail = true;
  await expect(card.getByText(/Port roles are unavailable/)).toBeVisible({
    timeout: 8500,
  });
  await expect(apply).toHaveCount(0);
  fail = false;
  pending = true;
  await card.getByRole("button", { name: "Refresh roles" }).click();
  await expect(card.getByText(/WAN eth0 → eth1/)).toBeVisible();
  await expect(apply).toHaveCount(0);
  pending = false;
  held = true;
  await card
    .getByRole("button", { name: "Resume LAN" })
    .click({ timeout: 9000 });
  await expect
    .poll(() => posts.filter((p) => p.endsWith("/resume")).length)
    .toBe(1);
  await expect(card.getByRole("button", { name: "Resume LAN" })).toHaveCount(0);
  expect(posts.filter((path) => !path.endsWith("/preview"))).toEqual([
    "/api/network/roles/apply",
    "/api/network/roles/resume",
  ]);
  await expect(lease).toContainText("192.0.2.9/24");
  for (const language of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(language);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (width === 390) {
        await row.click();
        await expect(
          page.locator("dialog[open] .object-details"),
        ).toContainText("eth1");
        await page.keyboard.press("Escape");
        await expect(row).toBeFocused();
      }
      if (
        info.project.name === "chromium" &&
        language === "ru" &&
        [390, 1440].includes(width)
      ) {
        await card.evaluate((e) => e.scrollIntoView({ block: "start" }));
        await page.screenshot({
          path: info.outputPath("ports-ru-" + width + ".png"),
        });
      }
    }
  }
}
