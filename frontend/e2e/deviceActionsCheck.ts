import { expect, type Page } from "@playwright/test";

export async function checkActions({ page }: { page: Page }) {
  const mac = "02:00:00:00:00:01",
    ip = "192.0.2.11";
  const device = {
    device_id: "1".repeat(32),
    zone: "lan",
    mac,
    revision: 1,
    name: "Printer",
    comment: "original",
    offline_after_minutes: 0,
    presence: "observed",
    addresses: [{ ip, leased: true, confidence: "observed" }],
  };
  const snap = {
    observed_at: null,
    stale: false,
    truncated: false,
    unavailable: [],
  };
  const json = async (path: string, data: unknown) =>
    page.route("**/api/" + path, (r) => r.fulfill({ json: data }));
  await json("auth/session", {
    authenticated: true,
    must_change_password: false,
  });
  await page.route("**/api/network/transaction", (r) =>
    r.fulfill({
      json: {
        transaction: null,
        can_confirm: false,
        server_time: new Date().toISOString(),
      },
    }),
  );
  await json("network/lan/reservations", {
    zone: "lan",
    entries: [],
    managed: true,
  });
  await json("network/firewall", { enabled: true });
  await json("network/firewall/rules", {
    policy_editable: true,
    device_states: [{ action: "block", reason: "manual" }],
    rules: {
      revision: "a".repeat(64),
      allow: [],
      block: [],
      devices: [{ zone: "lan", mac, action: "block" }],
      forwards: [
        { protocol: "tcp", wan_port: 4400, lan_address: ip, lan_port: 23 },
        {
          protocol: "udp",
          wan_port: 4401,
          lan_address: ip,
          lan_port: 23,
          enabled: false,
        },
      ],
    },
  });
  await json("network/sqm", {
    lan: "lan",
    device: "wan0",
    revision: "a".repeat(64),
    cake: true,
    fq_codel: true,
    peak_cpu_percent: null,
    available: false,
    clients_available: false,
    active: true,
    profile: {
      mode: "fq_codel",
      up_kbit: 3200,
      down_kbit: 6400,
      overhead: 18,
      clients: [{ mac, up_kbit: 900, down_kbit: 1200, priority: "normal" }],
    },
  });
  await json("network/routing", {
    revision: "abc",
    config: {
      paths: [
        {
          priority: 10,
          segment: "lan",
          mac,
          destination: "198.51.100.1",
          protocol: "tcp",
          path: "direct",
        },
      ],
    },
  });
  await json("vpn/status", {
    client: {
      stale: false,
      active: true,
      profile: { selected: { mac, ipv4: "192.0.2.88", mode: "kill" } },
    },
  });
  let devices = [device],
    writes = 0;
  await page.route("**/api/network/lan/devices", (r) =>
    r.fulfill({ json: { ...snap, devices } }),
  );
  page.on("request", (r) => {
    if (["PUT", "PATCH", "DELETE"].includes(r.method())) writes++;
  });
  await page.goto("/devices");
  await page.getByRole("button", { name: "Printer" }).click();
  const card = page.locator("#selected-device");
  await expect(card).toBeFocused();
  await card.getByText("Check access, limits, VPN and rules").click();
  await expect(card).toContainText("Internet blocked");
  await expect(card).toContainText("4400");
  await expect(card).not.toContainText("4401");
  await expect(card).toContainText("Upload 900");
  await expect(card.getByText("Review client limits")).toBeVisible();
  await expect(card).toContainText("Review the active shared queue");
  await expect(card).toContainText("198.51.100.1");
  await expect(card).toContainText("does not match");
  // Reassign the address after the preview, before opening the shared editor.
  const go = card.getByText("Review firewall and forwards");
  const origin = page.getByRole("region", { name: "Selected client" });
  for (const changed of [
    [{ ...device, addresses: [{ ...device.addresses[0], ip: "192.0.2.12" }] }],
    [{ ...device, zone: "guest" }],
    [
      device,
      {
        ...device,
        name: "Other",
        device_id: "2".repeat(32),
        mac: "02:00:00:00:00:02",
      },
    ],
  ]) {
    devices = changed;
    await go.click();
    const stored = await page.evaluate(() =>
      JSON.stringify([history.state, sessionStorage, localStorage]),
    );
    for (const value of [ip, mac, device.device_id])
      expect(stored).not.toContain(value);
    await expect(origin).toContainText("Cannot confirm this client.");
    await expect(
      page.getByRole("button", { name: "Apply firewall rules temporarily" }),
    ).toHaveCount(0);
    expect(writes).toBe(0);
    devices = [device];
    await origin.getByText("Back to device card").click();
    await card.getByText("Check access, limits, VPN and rules").click();
  }
  await go.click();
  await expect(
    page.getByRole("region", { name: "Selected client" }),
  ).toContainText(mac);
  const apply = page.getByRole("button", {
    name: "Apply firewall rules temporarily",
  });
  await expect(apply).toBeEnabled();
  const table = page.locator(".rule-book");
  await expect(table.getByText("Selected client")).toHaveCount(3);
  await table.getByRole("button", { name: "Port forward 1" }).click();
  const address = page.getByRole("textbox", { name: "LAN IPv4 address" });
  await address.fill("192.0.2.117");
  await expect(table.getByText("Selected client")).toHaveCount(2);
  await expect(
    page.getByText("This target does not match the selected client."),
  ).toBeVisible();
  await page.getByRole("button", { name: "Use client address " + ip }).click();
  await expect(address).toHaveValue(ip);
  await expect(table.getByText("Selected client")).toHaveCount(3);
  await page.route("**/api/network/firewall/rules", (r) => {
    if (r.request().method() !== "PUT") return r.fallback();
    return r.fulfill({
      status: 409,
      headers: { "X-Router-Device-Changed": "1" },
      json: { error: "device_binding_changed" },
    });
  });
  const [attempt] = await Promise.all([
    page.waitForRequest((r) => r.method() === "PUT"),
    apply.click(),
  ]);
  expect(attempt.headers()["x-router-device"]).toBe(
    device.device_id + " " + ip,
  );
  await expect(
    page.getByText("Cannot confirm this client. Reopen its card."),
  ).toBeVisible();
  await expect(apply).toBeEnabled();
  await apply.click();
  await expect(apply).toBeEnabled();
  expect(writes).toBe(1);
  writes = 0;
  await page.getByText("Back to device card").click();
  await expect(card).toBeFocused();
  await card.getByText("Edit device profile").click();
  const note = card.getByLabel("Device comment");
  await note.fill("unfinished");
  await card.getByText("Add reservation").click();
  await card.getByLabel("Reserved IPv4 address").fill("192.0.2.99");
  devices = [
    {
      ...device,
      mac: "02:00:00:00:00:02",
      device_id: "2".repeat(32),
      name: "Other",
    },
  ];
  await page.getByText("Refresh devices").click();
  await expect(
    page.getByText("The router no longer has this device in the registry."),
  ).toBeVisible();
  await expect(card.getByText("Save reservation")).toBeDisabled();
  await expect(card.getByText("Save device profile")).toBeDisabled();
  await expect(note).toHaveValue("unfinished");
  await expect(card.getByLabel("Reserved IPv4 address")).toHaveValue(
    "192.0.2.99",
  );
  await expect(card.getByText("Review firewall and forwards")).toHaveCount(0);
  // A restored document must revalidate the session and lose the old device
  // binding. A stale Back entry must never open the shared unscoped editor.
  await page.getByLabel("Panel layout").selectOption("workstation");
  expect(
    await page.evaluate(() => JSON.stringify(history.state)),
  ).not.toContain(device.device_id);
  await page.route("**/api/auth/session", (r) =>
    r.fulfill({ status: 401, json: { error: "unauthorized" } }),
  );
  await page.evaluate(() => {
    window.dispatchEvent(
      new PageTransitionEvent("pagehide", { persisted: true }),
    );
    window.dispatchEvent(
      new PageTransitionEvent("pageshow", { persisted: true }),
    );
  });
  await expect(page.locator(".session-screen")).toBeVisible();
  await expect(note).toHaveCount(0);
  await expect(card).toHaveCount(0);
  await json("network/transaction", {
    server_time: new Date().toISOString(),
    can_confirm: false,
    transaction: {
      id: "a".repeat(32),
      stage: "pending",
      kind: "static-wan",
      deadline: new Date(Date.now() + 90000).toISOString(),
    },
  });
  await json("auth/login", { must_change_password: false });
  await json("auth/session", {
    authenticated: true,
    must_change_password: false,
  });
  await page.locator(".dashboard-login input").fill("fixture");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator("h1")).toHaveText("Overview");
  await page.goBack();
  await expect(page.locator(".expired-selection")).toBeVisible();
  await expect(page.locator("#network-transaction [role=timer]")).toBeVisible();
  await expect(page.locator("body")).not.toContainText(mac);
  await expect(apply).toHaveCount(0);
  await expect(note).toHaveCount(0);
  expect(writes).toBe(0);
}
