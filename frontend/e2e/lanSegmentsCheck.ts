import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkLanSegments(
  { page }: { page: Page },
  info: TestInfo,
) {
  page.setDefaultTimeout(7500);
  const base = "/api/network/lan";
  const endpoint = {
    gateway: "192.0.2.1",
    subnet: "192.0.2.0/24",
    prefix: 24,
    url: "https://router.home.arpa:8443/lan",
  };
  const guest = {
    vid: 10,
    role: "guest",
    address: "198.18.10.1/24",
    pool_start: "198.18.10.100",
    pool_end: "198.18.10.110",
  };
  const iot = {
    ...guest,
    vid: 20,
    role: "iot",
    address: "198.18.20.1/24",
    pool_start: "198.18.20.100",
    pool_end: "198.18.20.110",
  };
  const ports = [
    { name: "eth1", pvid: 1, tagged: [10, 20] },
    { name: "eth2", pvid: 20, tagged: [] },
  ];
  const bridge = {
    stp: true,
    members: ["eth1", "eth2"],
    vlan: { segments: [guest, iot], ports },
  };
  const config = {
    address: "192.0.2.1/24",
    pool_start: "192.0.2.10",
    pool_end: "192.0.2.40",
    bridge,
  };
  const seg = {
    id: "legacy-lan",
    l2: "br-router-lan",
    cidr: endpoint.subnet,
    gateway: endpoint.gateway,
    active: true,
    managed: true,
    dhcp: {
      enabled: true,
      pool_start: config.pool_start,
      pool_end: config.pool_end,
    },
    dependencies: [
      { kind: "reservations", count: 2 },
      { kind: "routing", count: 1 },
    ],
  };
  let unavailable = false,
    stale = true;
  const posts: string[] = [];
  let lanReads = 0;
  await page.route("**/api/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    const ok = (json: unknown) => route.fulfill({ json });
    if (req.method() !== "GET") posts.push(path);
    if (path === "/api/auth/session")
      return ok({ authenticated: true, must_change_password: false });
    if (path === "/api/network/transaction")
      return ok({
        transaction: null,
        server_time: new Date().toISOString(),
        can_confirm: false,
      });
    if (path === base && req.method() === "GET") {
      lanReads++;
      return ok({
        interface: "br-router-lan",
        config,
        addresses: [config.address],
        ready: true,
        managed: true,
        wan_online: true,
        endpoint,
        vlan_ready: true,
        external_ap_ports: ports.map((port) => ({
          ...port,
          forwarding: true,
          ready: true,
        })),
      });
    }
    if (path === base + "/segments") {
      if (unavailable) return route.fulfill({ status: 503, json: {} });
      return ok({
        management_interface: "mgmt0",
        segments: [
          seg,
          {
            ...seg,
            id: "vlan-10",
            role: "guest",
            l2: "router-lan.10",
            vlan_id: 10,
            cidr: "198.18.10.0/24",
            gateway: "198.18.10.1",
            dhcp: {
              enabled: true,
              pool_start: guest.pool_start,
              pool_end: guest.pool_end,
            },
            dependencies: [],
          },
        ],
      });
    }
    if (path === base + "/preview") {
      const candidate = req.postDataJSON();
      expect(candidate.bridge.vlan.ports[0].tagged).toEqual([20, 10]);
      candidate.bridge.vlan.ports[0].tagged = [10, 20];
      if (stale) candidate.bridge.vlan.ports[0].pvid = 0;
      return ok({
        candidate,
        current: config,
        endpoint,
        revision: "b".repeat(64),
        reservations: 2,
        port_forwards: 0,
        blocked: [],
        blocked_count: 0,
      });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/lan");
  const root = page.locator("#lan-review");
  const inventory = page.locator(".lan-segments");
  const first = inventory.locator('[aria-label="legacy-lan"]');
  const summary = first.locator("summary");
  await summary.click();
  await expect(first).toContainText("DHCP reservations");
  await expect(first).toContainText("Routes");
  await expect(first).toContainText(
    "Removing the active LAN segment is unavailable.",
  );
  await first.getByRole("button", { name: "Go to bridge settings" }).click();
  await expect(root.locator("#lan-bridge")).toBeFocused();
  const ap = inventory.locator("[data-external-ap]");
  await ap.locator(":scope > summary").click();
  const reads = lanReads;
  await ap.getByRole("button", { name: "Check router ports" }).click();
  const mode = ap.getByLabel("Uplink mode");
  await mode.selectOption("trunk");
  const tags = ap.getByLabel("Tagged VLAN IDs, separated by commas");
  await ap.getByLabel(/Untagged VLAN ID/).fill("1");
  await tags.fill("20,20");
  await expect(ap).toContainText("Mismatch.");
  await tags.fill("20,10");
  await expect(ap).toContainText("The entered values match the plan.");
  await ap
    .getByRole("combobox", { name: "Router port", exact: true })
    .selectOption("eth2");
  await expect(tags).toHaveValue("");
  await mode.selectOption("access");
  await ap.getByLabel(/Untagged VLAN ID/).fill("20");
  await expect(ap).toContainText("The entered values match the plan.");
  expect(lanReads).toBe(reads + 1);
  expect(posts).toHaveLength(0);
  const preview = root.getByRole("button", { name: "Preview LAN change" });
  const apply = root.getByRole("button", { name: "Apply LAN temporarily" });
  const trunk = root.locator('[data-vlan-port="eth1"]');
  const field = trunk.getByLabel("Tagged VLAN IDs, separated by commas");
  const vid = root
    .locator('[data-segment="1"]')
    .getByLabel("VLAN ID", { exact: true });
  await vid.fill("10");
  await preview.click();
  await expect(vid).toBeFocused();
  await expect(vid).toHaveAccessibleDescription(/unique VLAN ID/);
  await vid.fill("20");
  await field.fill("10,10");
  await preview.click();
  await expect(field).toBeFocused();
  await expect(field).toHaveAccessibleDescription(/unique configured tags/);
  await field.fill("20,");
  await preview.click();
  await expect(field).toHaveAttribute("aria-invalid", "true");
  await root.getByRole("button", { name: "Discard LAN draft" }).click();
  await expect(field).toHaveValue("10,20");
  const remove = root.locator('[data-segment="0"]').getByRole("button");
  await expect(remove).toBeDisabled();
  await field.fill("20");
  await expect(remove).toBeEnabled();
  await remove.click();
  await expect(root.locator("[data-segment]")).toHaveCount(1);
  await root.getByRole("button", { name: "Discard LAN draft" }).click();
  await expect(field).toHaveValue("10,20");
  await field.fill("20, 10");
  for (const language of ["ru", "en"]) {
    await page.locator(".locale-control select").selectOption(language);
    if (language === "ru") await expect(ap).toContainText("Локальная сверка");
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      for (const target of [trunk, ap]) {
        await target.evaluate((e) => e.scrollIntoView({ block: "start" }));
        await expect
          .poll(() => page.evaluate(measureTargets))
          .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
        if (
          info.project.name === "chromium" &&
          language === "ru" &&
          [390, 1440].includes(width)
        ) {
          await page.screenshot({
            path: info.outputPath(
              "vlan-" + (target === ap ? "ap" : "port") + "-" + width + ".png",
            ),
          });
        }
      }
    }
  }
  await expect(field).toHaveValue("20, 10");
  expect(posts).toHaveLength(0);
  await preview.click();
  await expect(root).toContainText("The LAN request could not be completed.");
  await expect(apply).toHaveCount(0);
  stale = false;
  await preview.click();
  await expect(apply).toBeEnabled();
  await expect(root.locator(".lan-bridge-diff")).toContainText("PVID 1");
  await expect(field).toHaveValue("10,20");
  await field.fill("10");
  await expect(apply).toHaveCount(0);
  unavailable = true;
  const retry = inventory.getByRole("button", { name: "Refresh LAN segments" });
  await retry.click();
  await expect(inventory).toContainText(
    "The LAN segment inventory is unavailable.",
  );
  await expect(inventory).toContainText("out of date");
  await expect(first.getByRole("button")).toHaveCount(0);
  unavailable = false;
  await retry.click();
  await expect(first.getByRole("button")).toBeEnabled();
  await expect(field).toHaveValue("10");
  expect(posts).toEqual([base + "/preview", base + "/preview"]);
}
