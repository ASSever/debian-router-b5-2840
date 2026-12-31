import { edgeTargets, mobileForms, unavailablePages } from "./mobileReview";
import { checkReservationBatch } from "./reservationBatchCheck";
import { checkSettingsFile } from "./settingsFileCheck";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";

test.describe("mobile matrix", () => {
  test("distinguish a last-pixel target from a real overlay", edgeTargets);
  test.use({ hasTouch: true });
  test("route coverage and service outages", unavailablePages);
  test("empty, long and invalid rows", mobileForms);
});
test("session and sign-in failures preserve the distinction between outage and invalid credentials", async ({
  page,
}) => {
  let unavailable = true;
  let loginRequests = 0;
  await page.route("**/api/auth/session", async (route) => {
    await route.fulfill({
      status: unavailable ? 503 : 401,
      json: { error: unavailable ? "service_unavailable" : "unauthorized" },
    });
  });
  await page.route("**/api/auth/login", async (route) => {
    loginRequests++;
    await route.fulfill({
      status: 503,
      json: { error: "service_unavailable" },
    });
  });
  await page.goto("/internet");
  await expect(
    page.getByRole("heading", { name: "Static IPv4 settings" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Choose WAN and LAN ports" }),
  ).toBeVisible();
  const admin = page.getByRole("region", { name: "Administrator session" });
  await expect(
    admin.getByText("Unable to check the administrator session."),
  ).toBeVisible();
  await expect(
    admin.getByRole("button", { name: "Sign in", exact: true }),
  ).toHaveCount(0);

  unavailable = false;
  await admin.getByRole("button", { name: "Check session" }).click();
  const password = admin.getByLabel("Administrator password", { exact: true });
  await password.fill("mock-route-fixture");
  await admin.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(
    admin.getByText("Authentication is unavailable. Try again."),
  ).toBeVisible();
  await expect(
    admin.getByText("The administrator password is incorrect."),
  ).toHaveCount(0);
  await expect(password).toHaveValue("");
  expect(loginRequests).toBe(1);
  await page.getByRole("combobox", { name: "Language" }).selectOption("ru");
  await expect(page.locator("html")).toHaveAttribute("lang", "ru");
  await expect(page.getByRole("alert")).toHaveText(
    "Вход временно недоступен. Повторите попытку.",
  );
  await expect(
    page.getByRole("heading", { name: "Интернет", level: 1 }),
  ).toBeVisible();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("lang", "ru");
  await expect(page.getByRole("combobox", { name: "Язык" })).toHaveValue("ru");
  expect(await page.evaluate(() => Object.entries(localStorage))).toEqual([
    ["debian-router.locale", "ru"],
  ]);

  if (process.env.B5_E2E_PROVE_FAILURE) {
    throw new Error("intentional diagnostic probe");
  }
});

test(
  "bulk DHCP preserves hidden rows and resolves a lost response by ID",
  checkReservationBatch,
);

test(
  "settings file can be replaced without navigation and only a fresh preview is shown",
  checkSettingsFile,
);

const transactionID = "0123456789abcdef0123456789abcdef";
const deadline = Date.parse("2031-01-02T03:04:05Z");

test("port comparison follows a renamed connector and excludes virtual WAN", async ({
  page,
}) => {
  let refreshed = false;
  const ethernet = (name: string, id: string, carrier: boolean) => ({
    name,
    operational_state: "up",
    carrier,
    speed_mbps: null,
    hardware: {
      kind: "ethernet",
      presence: "present",
      device_id: id,
      path: "pci-fixture-" + id,
      physical_wan_eligible: true,
    },
  });
  await page.route("**/api/**", async (route) => {
    switch (new URL(route.request().url()).pathname) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/interfaces":
        return route.fulfill({
          json: {
            interfaces: [
              ...(refreshed
                ? [ethernet("renamed0", "port-a", true)]
                : [
                    ethernet("physical0", "port-a", false),
                    ethernet("physical1", "port-b", true),
                  ]),
              {
                name: "veth0",
                operational_state: "up",
                carrier: null,
                speed_mbps: null,
                hardware: {
                  kind: "virtual",
                  presence: "present",
                  physical_wan_eligible: false,
                },
              },
            ],
          },
        });
      default:
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
  });
  await page.goto("/internet");
  const wan = page.getByLabel("WAN interface", { exact: true });
  await expect(wan).toHaveValue("");
  await expect(wan.getByRole("option", { name: "veth0" })).toHaveCount(0);
  await page.getByRole("button", { name: "Capture link states" }).click();
  refreshed = true;
  await page.getByRole("button", { name: "Refresh ports" }).click();
  const renamed = page.getByRole("listitem").filter({ hasText: "renamed0" });
  await expect(renamed.getByText("Link changed")).toBeVisible();
  await expect(renamed.getByText("Speed unknown")).toBeVisible();
  await expect(
    page
      .getByRole("listitem")
      .filter({ hasText: "physical1" })
      .getByText("Device missing"),
  ).toBeVisible();
  await expect(wan).toHaveValue("");
});

test("configuration audit pages, exports, and restores a draft using its ETag", async ({
  page,
}) => {
  let revision = 2;
  const saved = {
    id: 2,
    time: "2026-12-11T00:00:00Z",
    session_id: "fixture-session",
    correlation_id: "fixture-request",
    action: "save",
    object_type: "desired-config",
    result: "success",
    revision_before: 1,
    revision_after: 2,
    source_revision: null,
  };
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    switch (url.pathname) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/config/audit":
        if (url.search) {
          expect(url.search).toBe("?before=2");
          return route.fulfill({
            json: {
              events: [{ ...saved, id: 1, correlation_id: "older-request" }],
              next: null,
            },
          });
        }
        return route.fulfill({
          json: {
            events:
              revision === 2
                ? [saved]
                : [
                    {
                      ...saved,
                      id: 3,
                      action: "rollback",
                      revision_before: 2,
                      revision_after: 3,
                      source_revision: 1,
                    },
                  ],
            next: 2,
          },
        });
      case "/api/config/desired":
        return route.fulfill({
          headers: { ETag: `"${revision}"` },
          json: { revision },
        });
      case "/api/config/desired/rollback":
        expect(route.request().headers()["if-match"]).toBe('"2"');
        expect(route.request().postDataJSON()).toEqual({ revision: 1 });
        revision++;
        return route.fulfill({ json: { revision } });
      case "/api/config/audit/export":
        return route.fulfill({ json: { events: [saved] } });
      default:
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
  });
  await page.goto("/system");
  const audit = page.getByRole("region", { name: "Configuration audit" });
  await expect(audit.getByText("fixture-request")).toBeVisible();
  await audit.getByRole("button", { name: "Older events" }).click();
  await expect(audit.getByText("older-request")).toBeVisible();
  await audit.getByRole("button", { name: "Newest events" }).click();
  await expect(audit.getByText("fixture-request")).toBeVisible();
  const exported = page.waitForEvent("download");
  await audit.getByRole("button", { name: "Export audit JSON" }).click();
  expect((await exported).suggestedFilename()).toBe("router-audit.json");
  await audit.getByRole("button", { name: "Restore draft revision 1" }).click();
  await expect(audit.getByText("Current draft revision 3")).toBeVisible();
  await expect(
    audit.getByText("The draft was restored as a new revision."),
  ).toBeVisible();
});

async function transactionFixture(context: BrowserContext) {
  const state = {
    kind: "static-wan",
    stage: "",
    time: deadline - 120_000,
    dropApplyResponse: false,
    canConfirm: true,
    unavailable: false,
    commands: [] as string[],
  };
  await context.route("**/api/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    switch (path) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/transaction":
        if (state.unavailable) {
          return route.fulfill({
            status: 503,
            json: { error: "network_transaction_unavailable" },
          });
        }
        return route.fulfill({
          json: {
            server_time: new Date(state.time).toISOString(),
            can_confirm:
              state.canConfirm &&
              state.stage === "pending" &&
              state.time < deadline,
            transaction: state.stage
              ? {
                  id: transactionID,
                  kind: state.kind,
                  stage: state.stage,
                  deadline: new Date(deadline).toISOString(),
                }
              : null,
          },
        });
      case "/api/network/wan/profile":
        return route.fulfill({
          json: {
            protocol: "dhcp",
            state: "leased",
            revision: 0,
            can_switch_ipv4: true,
            physical_device: "enp1s0",
            physical_carrier: true,
            ipv4: {
              addresses: ["198.51.100.10/24"],
              gateways: ["198.51.100.1"],
              dns: ["198.51.100.1"],
              default_route: true,
            },
            ipv6: {
              addresses: [],
              gateways: [],
              dns: [],
              default_route: false,
            },
          },
        });
      case "/api/network/wan/static":
        state.stage = "pending";
        if (state.dropApplyResponse) return route.abort();
        return route.fulfill({
          status: 202,
          json: {
            transaction_id: transactionID,
            expires_at: new Date(deadline).toISOString(),
          },
        });
      case "/api/network/wan/static/confirm":
      case "/api/network/wan/static/rollback":
      case "/api/network/wan/pppoe/confirm":
      case "/api/network/wan/pppoe/rollback": {
        expect(route.request().postDataJSON()).toEqual({
          transaction_id: transactionID,
        });
        expect(
          path.includes(state.kind === "pppoe" ? "/pppoe/" : "/static/"),
        ).toBe(true);
        state.commands.push(path);
        const confirm = path.endsWith("/confirm");
        state.stage = confirm ? "confirmed" : "rolled-back";
        return route.fulfill({
          json: { status: confirm ? "confirmed" : "rolled_back" },
        });
      }
      default:
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
  });
  return state;
}

function transactionBanner(page: Page) {
  return page.getByRole("region", { name: "Network transaction" });
}

async function applyStatic(page: Page) {
  await page.goto("/internet");
  const staticWAN = page.getByRole("region", { name: "Static IPv4 settings" });
  await expect(staticWAN.getByLabel("IPv4 address / prefix")).toHaveValue(
    "198.51.100.10/24",
  );
  await staticWAN.getByRole("button", { name: "Apply temporarily" }).click();
}

test("static WAN follows server state across reload, sections, and tabs", async ({
  page,
  context,
}) => {
  const state = await transactionFixture(context);
  await applyStatic(page);
  const banner = transactionBanner(page);
  await expect(banner.getByRole("timer")).toBeVisible();
  await page.reload();
  await expect(banner.getByRole("timer")).toHaveText(/^1:5\d$|^2:00$/);
  for (const apply of await page
    .getByRole("button", { name: "Apply temporarily" })
    .all()) {
    await expect(apply).toBeDisabled();
  }
  await page.getByRole("link", { name: "System", exact: true }).click();
  await expect(
    banner.getByText("The network change is awaiting confirmation."),
  ).toBeVisible();

  const second = await context.newPage();
  await second.goto("/lan");
  await transactionBanner(second)
    .getByRole("button", { name: "Confirm settings" })
    .click();
  await expect(
    banner.getByText("The router confirmed the network settings."),
  ).toBeVisible();
  await expect(
    banner.getByRole("button", { name: "Confirm settings" }),
  ).toHaveCount(0);
  expect(state.commands).toEqual(["/api/network/wan/static/confirm"]);
  expect(
    await page.evaluate(() => [localStorage.length, sessionStorage.length]),
  ).toEqual([0, 0]);
});

test("a lost apply response recovers the transaction and enables rollback", async ({
  page,
  context,
}) => {
  const state = await transactionFixture(context);
  state.dropApplyResponse = true;
  await applyStatic(page);
  const banner = transactionBanner(page);
  await banner
    .getByRole("button", { name: "Restore previous settings" })
    .click();
  await expect(
    banner.getByText("The router restored the previous network settings."),
  ).toBeVisible();
  expect(state.commands).toEqual(["/api/network/wan/static/rollback"]);
});

test("expired PPPoE keeps the pending state until the server reports a result", async ({
  page,
  context,
}) => {
  const state = await transactionFixture(context);
  state.kind = "pppoe";
  state.stage = "pending";
  state.canConfirm = false;
  const banner = transactionBanner(page);
  const confirm = banner.getByRole("button", { name: "Confirm settings" });
  await page.goto("/system");
  await expect(confirm).toBeDisabled();
  state.canConfirm = true;
  await expect(confirm).toBeEnabled();
  state.time = deadline;
  await expect(
    banner.getByText(/Waiting for the router to report the outcome/),
  ).toBeVisible();
  await expect(confirm).toBeDisabled();
  await expect(
    banner.getByText("The router restored the previous network settings."),
  ).toHaveCount(0);
  state.unavailable = true;
  await expect(
    banner.getByText(/Unable to refresh the network transaction/),
  ).toBeVisible();
  await expect(
    banner.getByRole("button", { name: "Restore previous settings" }),
  ).toBeDisabled();
  state.unavailable = false;
  state.stage = "failed";
  await expect(
    banner.getByText(
      "The router could not restore the previous network settings.",
    ),
  ).toBeVisible();
  await banner
    .getByRole("button", { name: "Restore previous settings" })
    .click();
  await expect(
    banner.getByText("The router restored the previous network settings."),
  ).toBeVisible();
  expect(state.commands).toEqual(["/api/network/wan/pppoe/rollback"]);
});

test("LAN interval totals, decimal bits and gaps survive period and viewport changes", async ({
  page,
}) => {
  let probes = 0;
  await page.route("**/healthz", (route) =>
    route.fulfill({ json: { status: "ok" } }),
  );
  await page.route("**/api/**", (route) => {
    const u = new URL(route.request().url());
    if (u.pathname === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (
      u.pathname === "/api/dashboard/overview" ||
      u.pathname === "/api/dashboard"
    )
      return route.fulfill({
        json: {
          stale: false,
          version: "fixture",
          points: [
            {
              sampled_at: new Date().toISOString(),
              traffic_available: true,
              interfaces: [],
              clients: [],
              lan_prefixes: [],
              system: {
                cpu_percent: 0,
                temperature_c: null,
                memory: null,
                disk: null,
                uptime_seconds: 90,
                wan: null,
                lan: null,
                wan_gateway: null,
                wan_dns: null,
                firewall_enabled: false,
                services: [],
              },
            },
          ],
        },
      });
    if (u.pathname === "/api/dashboard/history") {
      const step = Number(u.searchParams.get("step")),
        from = Number(u.searchParams.get("from")),
        to = Number(u.searchParams.get("to"));
      const volume = { download_bytes: step * 1000000, upload_bytes: 0 };
      return route.fulfill({
        json: {
          step,
          buckets: Array.from({ length: (to - from) / step }, (_, i) => ({
            start: from + i * step,
            observed_ms: i ? step * 1000 : 0,
            unknown: !i,
            reset: false,
            download_bytes:
              i === (to - from) / step - 1 ? volume.download_bytes : 0,
            upload_bytes: 0,
          })),
          totals: [
            {
              download_bytes: volume.download_bytes / 2,
              upload_bytes: 0,
              address: "192.0.2.1",
              device_id: "1234",
              generation: "1",
              segment: "192.0.2.0/24",
            },
            {
              download_bytes: volume.download_bytes / 2,
              upload_bytes: 0,
              address: "2001:db8::1",
              device_id: "1234",
              generation: "1",
              segment: "2001:db8::/64",
            },
          ],
          truncated: false,
        },
      });
    }
    if (u.searchParams.has("public_ipv4")) probes++;
    return route.fulfill({ status: 503, json: {} });
  });
  await page.goto("/monitoring");
  const region = page.getByRole("region", { name: "LAN traffic history" });
  await expect(region.getByText("Download 8 Mbit/s")).toBeVisible();
  await expect(region.locator("[data-gap=true]")).toHaveCount(1);
  await expect(region.locator("[data-gap=true] span")).toHaveCount(0);
  await expect(region.locator("tbody td").first()).toHaveAttribute(
    "data-bytes",
    "30000000",
  );
  await expect(region.locator("tbody tr")).toHaveCount(1);
  await expect(region.locator("tbody th")).toContainText(
    "192.0.2.1, 2001:db8::1",
  );
  await region.getByLabel("Period").selectOption("1");
  await expect(region.locator("tbody td").first()).toHaveAttribute(
    "data-bytes",
    "300000000",
  );
  await region.getByRole("button", { name: "Segments" }).click();
  await expect(region.locator("tbody tr")).toHaveCount(2);
  await expect(region.locator("tbody td").first()).toHaveAttribute(
    "data-bytes",
    "150000000",
  );
  await expect(region.getByText("2001:db8::/64")).toBeVisible();
  await page.setViewportSize({ width: 360, height: 780 });
  await expect(region.getByText("Download 8 Mbit/s")).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth + 1,
    ),
  ).toBe(true);
  const disclosure = region.locator(".chart-values summary");
  await disclosure.press("Enter");
  const values = region.locator(".chart-values table tbody");
  await expect(values.locator("tr").first().locator("td")).toHaveText([
    "Unavailable",
    "Unavailable",
  ]);
  await expect(values.locator("tr").nth(1).locator("td")).toHaveText([
    "0 bit/s",
    "0 bit/s",
  ]);
  await expect(values.locator("tr").last().locator("td")).toHaveText([
    "8 Mbit/s",
    "0 bit/s",
  ]);
  await disclosure.press("Enter");
  await expect(values).toBeHidden();
  expect(probes).toBe(0);
});
