import { captureBaseline } from "./baseline";
import { expect, type Page, type TestInfo } from "@playwright/test";

export async function checkDeviceTraffic(
  { page }: { page: Page },
  info: TestInfo,
) {
  await page.route("**/api/auth/session", (r) =>
    r.fulfill({ json: { authenticated: true, must_change_password: false } }),
  );
  await page.route("**/api/network/lan/reservations", (r) =>
    r.fulfill({ json: { zone: "lan", entries: [], managed: true } }),
  );
  const at = Date.UTC(2026, 1, 1);
  const devices = ["1", "2"].map((n) => ({
    zone: "lan",
    name: "Printer",
    mac: "02:00:00:00:00:0" + n,
    device_id: n.repeat(32),
    comment: "same",
    revision: 0,
    offline_after_minutes: 15,
    presence: "observed",
    addresses: [
      {
        ip: "192.0.2." + n,
        leased: true,
        nud: "REACHABLE",
        confidence: "observed",
        traffic: {
          from_ms: at,
          until_ms: at + 30000,
          upload: { bytes: 4500 },
          download: { bytes: 0 },
        },
      },
      {
        ip: "2001:db8::" + n,
        leased: false,
        nud: "STALE",
        confidence: "conflict",
        conflict_sources: ["neighbors", "reservations"],
      },
    ],
  }));
  const snap = {
    observed_at: new Date(at + 30000).toISOString(),
    stale: false,
    truncated: false,
    unavailable: [],
  };
  await page.route("**/api/network/lan/devices", (r) =>
    r.fulfill({ json: { ...snap, devices } }),
  );
  const reads: string[] = [];
  let fail = false;
  await page.route("**/api/network/lan/device-detail?*", (r) => {
    const q = new URL(r.request().url()).searchParams;
    const id = q.get("id")!;
    reads.push(id);
    if (fail) return r.fulfill({ status: 503, json: {} });
    const device = devices.find((d) => d.device_id === id);
    return r.fulfill({
      json: {
        ...snap,
        device,
        history: {
          step: Number(q.get("step")),
          partial: true,
          reset: true,
          truncated: false,
          stale: false,
          from_ms: at,
          until_ms: at + 30000,
          total: id.startsWith("1")
            ? { upload_bytes: 840, download_bytes: 0 }
            : null,
        },
      },
    });
  });
  await page.goto("/devices");
  const entries = page.getByRole("button", { name: "Printer", exact: true });
  await expect(entries).toHaveCount(2);
  expect(reads).toEqual([]);
  await entries.first().focus();
  await page.keyboard.press("Enter");
  const card = page.getByRole("region", {
    name: "Device traffic",
    exact: true,
  });
  await expect(card).toContainText("Sent 150 B/s · Received 0 B/s");
  await expect(card).toContainText("IPv6 · 2001:db8::1");
  await expect(card).toContainText(
    "Conflicting sources: LAN neighbors, DHCP reservations",
  );
  await expect(card).toContainText("Latest continuous window");
  await captureBaseline(page, info, "device-en", card);
  await expect(card).toContainText("840 B");
  await expect(card).toContainText("A LAN counter reset");
  expect(reads).toEqual([devices[0].device_id]);
  await card.getByLabel("Period").selectOption("1");
  await expect(card).toContainText("840 B");
  expect(reads).toEqual([devices[0].device_id, devices[0].device_id]);
  await entries.last().click();
  await expect(card).toHaveCount(1);
  await expect(card).toContainText("No attributed traffic");
  await expect(card).not.toContainText("840 B");
  expect(reads.at(-1)).toBe(devices[1].device_id);
  fail = true;
  const reload = card.getByRole("button", { name: "Reload device traffic" });
  await reload.focus();
  await page.keyboard.press("Enter");
  await expect(card.getByRole("alert")).toBeVisible();
  await expect(reload).toBeFocused();
  await expect(card).not.toContainText("150 B/s");
  fail = false;
  await page.keyboard.press("Enter");
  await expect(card).toContainText("150 B/s");
  await page.getByLabel("Language").selectOption("ru");
  await expect(
    page.getByRole("region", { name: "Трафик устройства", exact: true }),
  ).toContainText("Передача 150 Б/с");
}
