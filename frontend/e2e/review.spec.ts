import { updateCheck } from "./updateCheck";
import { backupCheck } from "./backupCheck";
import { auditCheck } from "./auditCheck";
import { accessCheck } from "./accessCheck";
import { maintenanceCheck } from "./maintenanceCheck";
import { zapretCheck } from "./zapretCheck";
import { proxyCheck } from "./proxyCheck";
import { vpnServerCheck } from "./vpnServerCheck";
import { vpnClientCheck } from "./vpnClientCheck";
import { pathsCheck } from "./pathsCheck";
import { checkRoutingPage } from "./routingCheck";
import { checkIGD } from "./igdCheck";
import { checkFirewallRules } from "./firewallRulesCheck";
import { checkFirewallZones } from "./firewallZonesCheck";
import { checkLanDNS } from "./lanDNSCheck";
import { checkLanSegments } from "./lanSegmentsCheck";
import { checkLanProfile } from "./lanProfileCheck";
import { checkSQM } from "./sqmCheck";
import { checkWanLine } from "./wanLineCheck";
import { checkWanProfiles } from "./wanProfilesCheck";
import { checkPortRoles } from "./portRolesCheck";
import { checkContainers } from "./containersCheck";
import { checkMQTT } from "./mqttCheck";
import { checkDDNS } from "./ddnsCheck";
import { checkServices } from "./serviceCheck";
import { checkMeasurements } from "./measurementCheck";
import { checkDiagnostics } from "./diagnosticCheck";
import { checkHistory } from "./historyCheck";
import { checkMonitor } from "./systemMonitorCheck";
import { checkStrip } from "./operationStripCheck";
import { checkRegistry } from "./registryCheck";
import { checkProfile } from "./profileCheck";
import { checkObjects } from "./objectCheck";
import { checkRead } from "./readCheck";
import { edgeTargets, mobileForms, unavailablePages } from "./mobileReview";
import { checkReservationViews } from "./reservationViewsCheck";
import { checkActions } from "./deviceActionsCheck";
import { checkDeviceTraffic } from "./deviceTrafficCheck";
import { checkTopology } from "./topologyCheck";
import { checkReservationBatch } from "./reservationBatchCheck";
import { checkFileOperation, checkFileReview } from "./fileOperationCheck";
import { checkSettingsFile } from "./settingsFileCheck";
import { checkPocket } from "./pocketCheck";
import { checkWorkbench } from "./workbenchCheck";
import { checkSession } from "./sessionCheck";
import { checkTheme } from "./themeCheck";
import { expect, test } from "@playwright/test";

test("signed application update verifies identity and reconnects without replay", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await updateCheck({ page }, info);
});

test("backup archive verifies bytes and binds restore consent to the selection", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await backupCheck({ page }, info);
});

test("configuration audit pages, exports, and restores a draft using its ETag", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await auditCheck({ page }, info);
});

test("Account and LAN trust require a fresh approval for each action", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await accessCheck({ page }, info);
});

test("System permits protect drafts and verify boot identity", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await maintenanceCheck({ page }, info);
});

test("Zapret keeps edits during review and verifies stale changes", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await zapretCheck({ page }, info);
});

test("LAN resolver protects fallback, list review, reads and DNS writes", async ({
  page,
}, info) => {
  test.setTimeout(95000);
  await checkLanDNS({ page }, info);
});

test("LAN segment port assignments, bridge preview and local AP comparison", async ({
  page,
}, info) => {
  test.setTimeout(95000);
  await checkLanSegments({ page }, info);
});

test("LAN pool errors, protected previews, lost apply and recovery share one profile", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await checkLanProfile({ page }, info);
});

test("SQM keeps readings, revisions and limits separate", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await checkSQM({ page }, info);
});

test("Ethernet settings and PPPoE share a revision but keep independent drafts", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await checkWanLine({ page }, info);
});

test("WAN profile, saved draft and lease stay distinct", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await checkWanProfiles({ page }, info);
});

test("Port roles require a fresh matching preview", async ({ page }, info) => {
  test.setTimeout(80000);
  await checkPortRoles({ page }, info);
});

test("Portainer requires current local observations", checkContainers);
test("MQTT connection, profile and publication are distinct", checkMQTT);
test("DDNS profile does not claim publication", checkDDNS);
test("service registry restricts monitor and verifies readback", checkServices);
test("diagnostic tools bound journal and file downloads", checkMeasurements);

test(
  "diagnostic sources keep link DNS TCP and UART distinct",
  checkDiagnostics,
);

test(
  "shared DHCP views distinguish current and reserved addresses",
  checkReservationViews,
);
test(
  "device editors return by identity and freeze a missing owner without losing the note",
  checkActions,
);

test.beforeEach(async ({ page }) => {
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://router.test") return route.abort();
    if (url.pathname === "/healthz")
      return route.fulfill({ json: { status: "ok" } });
    if (url.pathname === "/api/auth/session")
      return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    if (url.pathname.startsWith("/api/")) return route.abort();
    if (["/assets/app.js", "/assets/app.css"].includes(url.pathname))
      return route.fulfill({ path: "dist" + url.pathname });
    if (route.request().isNavigationRequest())
      return route.fulfill({ path: "dist/index.html" });
    return route.abort();
  });
});

test("Settings file review protects group boundaries, drafts and revisions", async ({
  page,
}, info) => {
  test.setTimeout(80000);
  await checkFileReview({ page }, info);
});
test(
  "file operation recovers after a lost response and reload",
  checkFileOperation,
);

test(
  "workstation access from a private route exposes only session and API status",
  checkSession,
);

test(
  "desktop menu and local search cover each registered page",
  checkWorkbench,
);

test("workstation colors, keyboard focus, touch targets and zoom", checkTheme);

test(
  "Device traffic follows the selected identity and distinguishes zero from gaps",
  checkDeviceTraffic,
);

test(
  "Topology, independent fault actions, unconfirmed AP and 200% zoom",
  checkTopology,
);

test("keyboard bypass, translated titles and direct links", async ({
  page,
}) => {
  await page.goto("/internet");
  await expect(page).toHaveTitle("Internet — Debian Router");
  const skip = page.getByRole("button", { name: "Skip to page content" });
  await skip.focus();
  await expect(skip).toBeInViewport();
  await page.keyboard.press("Enter");
  await expect(page.locator("h1")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(
    page.getByLabel("Administrator password", { exact: true }),
  ).toBeFocused();
  await page.getByLabel("Language").selectOption("ru");
  await expect(page).toHaveTitle("Интернет — Debian Router");
  await page.getByRole("link", { name: "Система", exact: true }).click();
  await expect(page.locator("h1")).toBeFocused();
  await expect(page).toHaveTitle("Система — Debian Router");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("lang", "ru");
  await expect(
    page.getByRole("button", { name: "Перейти к содержимому страницы" }),
  ).toHaveCount(1);
});

test("first sign-in explains password replacement in both languages", async ({
  page,
}) => {
  await page.route("**/api/auth/session", (route) =>
    route.fulfill({
      json: { authenticated: true, must_change_password: true },
    }),
  );
  await page.goto("/");
  await expect(
    page.locator("input[name=password]"),
  ).toHaveAccessibleDescription(/temporary password/);
  await page.getByLabel("Language").selectOption("ru");
  await expect(
    page.locator("input[name=password]"),
  ).toHaveAccessibleDescription(/временный пароль/);
  await expect(page.locator("input[autocomplete=new-password]")).toBeVisible();
});

test.describe("small touch screen", () => {
  test.use({ hasTouch: true, viewport: { width: 320, height: 720 } });
  test(
    "pocket navigation, safe areas, Back and active operations",
    checkPocket,
  );
  test("menu, Escape, history and recovery after session outage", async ({
    page,
  }) => {
    const session = "**/api/auth/session";
    await page.route(session, (route) =>
      route.fulfill({ status: 503, json: { error: "service_unavailable" } }),
    );
    await page.goto("/");
    await expect(page.getByRole("alert")).toBeVisible();
    await page.unroute(session);
    await page.getByRole("button", { name: "Check session" }).tap();
    await expect(
      page.locator("input[autocomplete=current-password]"),
    ).toBeVisible();
    const menu = page.getByRole("button", { name: "Menu" });
    await menu.tap();
    await expect(page.locator("nav a")).toHaveCount(15);
    await page.locator("nav a").first().focus();
    await page.keyboard.press("Escape");
    await expect(menu).toBeFocused();
    await expect(page.locator("nav")).toBeHidden();
    await menu.tap();
    await page.getByRole("link", { name: "Diagnostics", exact: true }).tap();
    await expect(page.locator("h1")).toHaveText("Diagnostics");
    await expect(menu).toHaveAttribute("aria-expanded", "false");
    await page.goBack();
    await expect(page.locator("h1")).toHaveText("Overview");
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(320);
  });
});

test("routing exposes its firewall dependency and restores focus after a read", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/api/auth/session", (route) =>
    route.fulfill({
      json: { authenticated: true, must_change_password: false },
    }),
  );
  await page.route("**/api/network/transaction", (route) =>
    route.fulfill({
      json: {
        server_time: new Date().toISOString(),
        transaction: null,
        can_confirm: false,
      },
    }),
  );
  let response = 503;
  const requests: string[] = [];
  await page.route("**/api/network/firewall", (route) => {
    requests.push(route.request().method() + " firewall");
    return route.fulfill({
      status: response,
      json: response === 200 ? { enabled: false } : { error: "unavailable" },
      headers: { "Retry-After": "1" },
    });
  });
  await page.route("**/api/network/routing", (route) => {
    requests.push(route.request().method() + " routing");
    return route.fulfill({
      json: {
        config: { routes: [], ipv6: null },
        observed_routes: [],
        ipv6_active: false,
      },
    });
  });
  await page.goto("/routing");
  const area = page.getByRole("region", {
    name: "Routing settings",
    exact: true,
  });
  const issue = area.getByRole("alert");
  await expect(issue).toContainText("Firewall status is unavailable.");
  await expect(issue).toHaveCSS("color", "rgb(255, 175, 183)");
  await expect(issue).toHaveCSS("background-color", "rgb(70, 40, 49)");
  await expect(issue.locator("[aria-hidden=true]")).toHaveText("⚠");
  expect(await issue.ariaSnapshot()).toContain("alert");
  const retry = area.getByRole("button", { name: "Refresh firewall status" });
  await expect(retry).toBeVisible();
  const before = requests.length;
  response = 429;
  await retry.focus();
  await page.keyboard.press("Enter");
  await expect(issue).toContainText("Too many requests");
  await expect(retry).toBeDisabled();
  await expect(retry).toBeEnabled();
  expect(requests.length).toBe(before + 1);
  response = 200;
  await retry.focus();
  await page.keyboard.press("Enter");
  const empty = area
    .getByRole("status")
    .filter({ hasText: "No routes in the kernel table." });
  await expect(empty).toBeVisible();
  await expect(empty).not.toHaveCSS("color", "rgb(255, 175, 183)");
  await expect(retry).toBeFocused();
  await expect(issue).toHaveCount(0);
  expect(requests.slice(before)).toEqual([
    "GET firewall",
    "GET firewall",
    "GET routing",
  ]);
  await page.getByLabel("Language").selectOption("ru");
  await expect(page.getByText("В таблице ядра нет маршрутов.")).toBeVisible();
  response = 403;
  const action = page.getByRole("button", {
    name: "Обновить состояние экрана",
  });
  await action.click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Нет прав для просмотра" }),
  ).toBeVisible();
  await expect(action).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Выйти", exact: true }),
  ).toBeVisible();
});

test.describe("mobile matrix", () => {
  test("distinguish a last-pixel target from a real overlay", edgeTargets);
  test.use({ hasTouch: true });
  test.setTimeout(150000);
  test(
    "all registered pages handle unavailable data and require a scenario",
    unavailablePages,
  );
  test(
    "empty, long and invalid rows preserve the selected device",
    mobileForms,
  );
});
test.describe("touch controls", () => {
  test.use({ hasTouch: true });
  test("expanded reservation actions have distinct targets and keep the original binding", async ({
    page,
  }) => {
    await deviceFixture(page);
    const entry = { mac: "02:00:00:00:00:01", address: "192.0.2.19" };
    const writes: unknown[] = [];
    await page.route("**/api/network/lan/reservations", (route) => {
      const request = route.request();
      if (request.method() === "DELETE") {
        writes.push(request.postDataJSON());
        return route.fulfill({ status: 204 });
      }
      return route.fulfill({
        json: {
          zone: "lan",
          entries: writes.length ? [] : [entry],
          managed: true,
        },
      });
    });
    await page.setViewportSize({ width: 320, height: 700 });
    await page.reload();
    const actions = page.getByRole("button", {
      name: "Actions for " + entry.mac,
    });
    const edit = page.getByRole("button", { name: "Edit " + entry.mac });
    const remove = page.getByRole("button", { name: "Delete " + entry.mac });
    await actions.tap();
    await expect(edit).toBeVisible();
    for (const target of [actions, edit, remove]) {
      await target.scrollIntoViewIfNeeded();
      expect(await target.evaluate(hitTarget)).toBe(true);
    }
    await edit.focus();
    await page.keyboard.press("Escape");
    await expect(actions).toBeFocused();
    await expect(remove).toBeHidden();
    await actions.tap();
    await edit.tap();
    await expect(
      page
        .getByRole("region", { name: "DHCP reservations", exact: true })
        .getByLabel("Reserved IPv4 address"),
    ).toHaveValue(entry.address);
    await page.getByRole("button", { name: "Cancel edit", exact: true }).tap();
    expect(writes).toEqual([]);
    await remove.tap();
    await expect(actions).toHaveCount(0);
    expect(writes).toEqual([
      {
        previous_mac: entry.mac,
        previous_address: entry.address,
        expected_zone: "lan",
      },
    ]);
  });

  test("rotation, safe areas and a reduced visual viewport preserve focus and access to a pending decision", async ({
    page,
  }) => {
    await deviceFixture(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/system");
    const banner = page.locator("#network-transaction");
    const opener = page.getByRole("button", {
      name: "Restore archive",
      exact: true,
    });
    await expect(banner.getByRole("timer")).toBeVisible();
    await opener.tap();
    const modal = page.getByRole("dialog");
    const field = modal.locator("input[name=password]");
    await field.tap();
    await page.setViewportSize({ width: 844, height: 390 });
    await page.evaluate(() => {
      const root = document.documentElement;
      for (const [side, inset] of Object.entries({
        left: 38,
        right: 38,
        top: 8,
        bottom: 12,
      }))
        root.style.setProperty("--safe-" + side, inset + "px");
      const viewport = window.visualViewport!;
      Object.defineProperties(viewport, {
        height: { configurable: true, value: 205 },
        offsetTop: { configurable: true, value: 18 },
      });
      viewport.dispatchEvent(new Event("resize"));
    });
    await expect
      .poll(() =>
        modal.evaluate((el) => {
          const r = el.getBoundingClientRect();
          return (
            r.left >= 38 &&
            r.right <= 844 - 38 &&
            r.top >= 26 &&
            r.bottom <= 223 - 12
          );
        }),
      )
      .toBe(true);
    await expect(field).toBeFocused();
    await expect.poll(() => field.evaluate(hitTarget)).toBe(true);
    const jump = modal.getByRole("button", {
      name: "Cancel and review network change",
    });
    await jump.scrollIntoViewIfNeeded();
    expect(await jump.evaluate(hitTarget)).toBe(true);
    await jump.tap();
    await expect(modal).toBeHidden();
    await expect(banner).toBeFocused();
    await expect(
      banner.getByRole("button", { name: "Restore previous settings" }),
    ).toBeEnabled();
    await expect(banner.getByRole("timer")).toBeVisible();
  });

  test("large text keeps errors, actions and modal cancellation readable", async ({
    page,
  }) => {
    await deviceFixture(page);
    await page.goto("/system");
    await page.setViewportSize({ width: 390, height: 720 });
    await page.evaluate(
      () => (document.documentElement.style.fontSize = "200%"),
    );
    const error = page.getByRole("alert").first();
    await expect(error).toBeVisible();
    expect(
      await error.evaluate(
        (el) =>
          el.scrollWidth <= el.clientWidth + 1 &&
          el.scrollHeight <= el.clientHeight + 1,
      ),
    ).toBe(true);
    const opener = page.getByRole("button", {
      name: "Restore archive",
      exact: true,
    });
    await opener.tap();
    const modal = page.getByRole("dialog");
    const submit = modal.getByRole("button", { name: "Preview changes" });
    await submit.scrollIntoViewIfNeeded();
    expect(await submit.evaluate(hitTarget)).toBe(true);
    expect(
      await modal.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    ).toBe(true);
    await modal.getByRole("button", { name: "Cancel", exact: true }).tap();
    await expect(opener).toBeFocused();
  });
});
function hitTarget(element: HTMLElement | SVGElement) {
  const r = element.getBoundingClientRect();
  return (
    Math.min(r.width, r.height) >= 44 &&
    element.contains(
      document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2),
    )
  );
}

async function deviceFixture(page: import("@playwright/test").Page) {
  const state = {
    writes: 0,
    fail: true,
    authorized: true,
    name: "Printer",
    revision: 1,
  };
  const session = { authenticated: true, must_change_password: false };
  await page.route("**/api/auth/session", (route) =>
    state.authorized
      ? route.fulfill({ json: session })
      : route.fulfill({ status: 401, json: {} }),
  );
  await page.route("**/api/auth/login", (route) => {
    state.authorized = true;
    return route.fulfill({ json: session });
  });
  const deadline = new Date(Date.now() + 90000).toISOString();
  await page.route("**/api/network/transaction", (route) =>
    route.fulfill({
      json: {
        server_time: new Date().toISOString(),
        can_confirm: false,
        transaction: {
          id: "a".repeat(32),
          stage: "pending",
          kind: "static-wan",
          deadline,
        },
      },
    }),
  );
  await page.route("**/api/network/lan/reservations", (route) =>
    route.fulfill({ json: { zone: "lan", entries: [], managed: true } }),
  );
  await page.route("**/api/network/lan/devices", (route) => {
    const row = {
      name: state.name,
      zone: "lan",
      mac: "02:00:00:00:00:01",
      revision: state.revision,
      offline_after_minutes: 15,
      comment: "",
      presence: "observed",
      addresses: [],
    };
    if (route.request().method() === "PATCH") {
      state.writes++;
      state.revision++;
      if (state.fail)
        return route.fulfill({
          status: 409,
          json: { error: "device_revision_conflict" },
        });
      state.name = route.request().postDataJSON().name;
      return route.fulfill({
        json: { ...row, name: state.name, revision: state.revision },
      });
    }
    return route.fulfill({
      json: {
        observed_at: null,
        unavailable: [],
        devices: [row, { ...row, mac: "02:00:00:00:00:02", name: "Laptop" }],
      },
    });
  });
  await page.goto("/devices");
  await page.getByRole("button", { name: "Printer" }).click();
  await page.getByRole("button", { name: "Edit device profile" }).click();
  return {
    state,
    name: page.getByLabel("Device name", { exact: true }),
    dialog: page.getByRole("dialog"),
    link: page.getByRole("link", { name: "Internet", exact: true }),
  };
}

test("panel choice preserves the same draft and decision timer", async ({
  page,
}) => {
  const { name, state, link, dialog } = await deviceFixture(page);
  const layout = page.getByLabel("Panel layout");
  await expect(layout).toHaveValue("classic");
  const timer = page.locator("#network-transaction [role=timer]");
  await expect(timer).toBeVisible();
  await timer.evaluate((node) => node.setAttribute("data-probe", "same"));
  await name.fill("Unsaved printer");
  for (const mode of ["workstation", "classic", "workstation"]) {
    await layout.selectOption(mode);
    await expect(page.locator(".page-shell")).toHaveAttribute(
      "data-shell",
      mode,
    );
    await expect(timer).toHaveAttribute("data-probe", "same");
    await expect(name).toHaveValue("Unsaved printer");
  }
  await link.click();
  await expect(dialog).toBeVisible();
  await dialog.getByText("Discard changes and continue").click();
  await expect(page.locator("h1")).toHaveText("Internet");
  await page.reload();
  await expect(layout).toHaveValue("workstation");
  await page.goto("/?ui=classic");
  await expect(layout).toHaveValue("classic");
  await expect(timer).toBeVisible();
  await page.goto("/devices");
  await expect(layout).toHaveValue("classic");
  expect(state.writes).toBe(0);
});

test("panel choice works in memory when the tab rejects storage", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "sessionStorage", {
      get() {
        throw new DOMException("Blocked", "SecurityError");
      },
    });
  });
  await page.goto("/devices?igd=a#ports");
  await page.getByLabel("Language").selectOption("ru");
  const layout = page.getByLabel("Вид панели");
  await expect(layout).toHaveValue("classic");
  await layout.selectOption("workstation");
  await expect(page.locator(".brand-name")).toHaveText("B5 Router OS");
  await expect(page).toHaveURL(/devices\?igd=a#ports$/);
  await page.reload();
  await expect(layout).toHaveValue("classic");
  await expect(page.locator("input[name=password]")).toBeVisible();
});

test("a broken preview offers a direct classic entry before rendering it again", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const set = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      if (name === "data-shell" && value === "workstation")
        throw new Error("synthetic render fault");
      set.call(this, name, value);
    };
  });
  await page.goto("/");
  await page.evaluate(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.reload();
  const recovery = page.getByRole("link", { name: "Open the classic panel" });
  await expect(recovery).toHaveAttribute("href", "/?ui=classic");
  await expect(page.locator("body")).not.toContainText(
    "synthetic render fault",
  );
  await recovery.press("Enter");
  await expect(page.getByLabel("Panel layout")).toHaveValue("classic");
  await expect(page.locator("input[name=password]")).toBeVisible();
  await expect(page.locator("#page-navigation")).toHaveCount(1);
});

test("dirty forms survive cancellation, timer updates and a failed save", async ({
  page,
}) => {
  const { state, name, dialog, link } = await deviceFixture(page);
  const unload = () =>
    page.evaluate(
      () =>
        !window.dispatchEvent(new Event("beforeunload", { cancelable: true })),
    );
  expect(await unload()).toBe(false);
  await name.fill("Test");
  expect(await unload()).toBe(true);
  await name.fill(" Printer ");
  expect(await unload()).toBe(false);
  await name.fill("New printer");
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(name).toHaveValue("New printer");
  await page.getByRole("button", { name: "Laptop" }).click();
  await expect(dialog).toBeVisible();
  const timer = page.locator('[role="timer"]').first();
  const before = await timer.textContent();
  await expect(timer).not.toHaveText(before!);
  await page.keyboard.press("Escape");
  await expect(name).toBeFocused();
  await expect(name).toHaveValue("New printer");
  const mac = page.getByLabel("Client MAC address");
  await mac.fill("02:00:00:00:00:03");
  await link.click();
  await expect(dialog).toContainText("Forms with unsaved changes: 2.");
  await expect(
    dialog.getByText("Save device profile and continue"),
  ).toHaveCount(0);
  await dialog.getByText("Stay on this page").click();
  await expect(mac).toBeFocused();
  await expect(name).toHaveValue("New printer");
  await mac.fill("");
  await link.click();
  await dialog.getByText("Save device profile and continue").click();
  await expect(page.getByText(/device profile changed/)).toBeVisible();
  await expect(page).toHaveURL(/\/devices$/);
  await expect(name).toHaveValue("New printer");
  expect(state.writes).toBe(1);
  await expect(
    page.getByRole("button", { name: "Save device profile", exact: true }),
  ).toBeDisabled();
  await page.getByText("Discard draft and edit current profile").click();
  await expect(name).toHaveValue("Printer");
  await name.fill("New printer");
  state.fail = false;
  await link.click();
  await dialog.getByText("Save device profile and continue").click();
  await expect(page).toHaveURL(/\/internet$/);
  await expect(page.locator("h1")).toHaveText("Internet");
  await expect(dialog).toHaveCount(0);
  expect(state.writes).toBe(2);
  expect(state.name).toBe("New printer");
  expect(await unload()).toBe(false);
});

test("session expiry drops a blocked transition and all previous edits", async ({
  page,
}) => {
  const { state, name, dialog, link } = await deviceFixture(page);
  await page.getByLabel("Panel layout").selectOption("workstation");
  await expect(page.locator(".open-sections a")).toHaveCount(1);
  await name.fill("Previous session");
  await link.click();
  await expect(dialog).toBeVisible();
  state.authorized = false;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toHaveCount(0);
  await expect(name).toHaveCount(0);
  await expect(page.locator(".open-sections")).toHaveCount(0);
  state.name = "Next user";
  await page
    .getByLabel("Administrator password", { exact: true })
    .fill("only-a-fixture");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator(".open-sections a")).toHaveCount(1);
  await expect(page.locator(".open-sections a")).toHaveText("Overview");
  await page.getByRole("link", { name: "Devices", exact: true }).click();
  await page.getByRole("button", { name: "Next user" }).click();
  await page.getByRole("button", { name: "Edit device profile" }).click();
  await expect(name).toHaveValue("Next user");
  await expect(dialog).toHaveCount(0);
  expect(state.writes).toBe(0);
  expect(
    await page.evaluate(() =>
      JSON.stringify([localStorage, sessionStorage, history.state]),
    ),
  ).not.toContain("Previous session");
});

test("history forward, discard and switching devices respect the selected scope", async ({
  page,
}) => {
  const { name, dialog, link, state } = await deviceFixture(page);
  await link.click();
  await expect(page.locator("h1")).toHaveText("Internet");
  await page.goBack();
  await expect(page.locator("h1")).toHaveText("Devices");
  await page.getByRole("button", { name: "Printer" }).click();
  await page.getByRole("button", { name: "Edit device profile" }).click();
  await name.fill("Temporary");
  await page.goForward();
  await expect(dialog).toBeVisible();
  await dialog.getByText("Stay on this page").click();
  await expect(page).toHaveURL(/\/devices$/);
  await expect(name).toBeFocused();
  await page.getByRole("button", { name: "Laptop" }).click();
  await dialog.getByText("Discard changes and continue").click();
  await expect(page.getByRole("heading", { name: "Laptop" })).toBeVisible();
  await page.getByRole("button", { name: "Edit device profile" }).click();
  await name.fill("Second edit");
  const banner = page.locator('[role="timer"]').first();
  const timer = await banner.elementHandle();
  await page.goForward();
  await dialog.getByText("Discard changes and continue").click();
  await expect(page.locator("h1")).toHaveText("Internet");
  await expect(banner).toBeVisible();
  expect(await timer!.evaluate((element) => element.isConnected)).toBe(true);
  await expect(page).toHaveURL(/\/internet$/);
  await page.goBack();
  await expect(name).toHaveCount(0);
  expect(state.writes).toBe(0);
});

test("LAN and WAN undo clear warnings and expired secrets never return", async ({
  page,
}) => {
  let authenticated = true;
  const session = { authenticated: true, must_change_password: false };
  await page.route("**/api/auth/session", (route) =>
    authenticated
      ? route.fulfill({ json: session })
      : route.fulfill({ status: 401, json: {} }),
  );
  await page.route("**/api/auth/login", (route) => {
    authenticated = true;
    return route.fulfill({ json: session });
  });
  await page.route("**/api/network/lan", (route) =>
    route.fulfill({
      json: {
        addresses: [],
        managed: true,
        revision: 1,
        config: {
          address: "192.0.2.1/24",
          pool_start: "192.0.2.10",
          pool_end: "192.0.2.20",
        },
      },
    }),
  );
  await page.goto("/lan");
  const gateway = page.getByLabel("LAN IPv4 gateway", { exact: true });
  await expect(gateway).toHaveValue("192.0.2.1");
  await gateway.fill("192.0.2.2");
  const dialog = page.getByRole("dialog");
  const internet = page.getByRole("link", { name: "Internet", exact: true });
  await internet.click();
  await dialog.getByText("Stay on this page").click();
  await expect(gateway).toBeFocused();
  await gateway.fill("192.0.2.1");
  await internet.click();
  const address = page.getByLabel("IPv4 address / prefix", { exact: true });
  await address.fill("198.51.100.1/24");
  const secret = page.getByLabel("PPPoE password", { exact: true });
  const marker = "fixture-" + Date.now();
  await secret.fill(marker);
  await expect(address).toHaveValue("198.51.100.1/24");
  await expect(secret).toHaveValue(marker);
  const devices = page.getByRole("link", { name: "Devices", exact: true });
  await devices.click();
  await expect(dialog).toContainText("Forms with unsaved changes: 2.");
  await page.keyboard.press("Escape");
  await expect(secret).toBeFocused();
  await address.fill("");
  await devices.click();
  await expect(dialog).toContainText("Forms with unsaved changes: 1.");
  const storage = () =>
    page.evaluate(() =>
      JSON.stringify([localStorage, sessionStorage, history.state]),
    );
  expect(await storage()).not.toContain(marker);
  authenticated = false;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toHaveCount(0);
  await expect(secret).toHaveCount(0);
  await page
    .getByLabel("Administrator password", { exact: true })
    .fill("only-a-fixture");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await internet.click();
  await expect(secret).toHaveValue("");
  await devices.click();
  await expect(page.locator("h1")).toHaveText("Devices");
  expect(await storage()).not.toContain(marker);
});

test.describe("repeat navigation on a touch screen", () => {
  test.use({ hasTouch: true, viewport: { width: 390, height: 844 } });
  test("Forward when focus returns opens a fresh dialog", async ({ page }) => {
    const { name, dialog, state } = await deviceFixture(page);
    await page.getByRole("button", { name: "Menu" }).tap();
    await page.getByRole("link", { name: "Internet", exact: true }).tap();
    await expect(page.locator("h1")).toHaveText("Internet");
    await page.goBack();
    await page.getByRole("button", { name: "Printer" }).tap();
    await page.getByRole("button", { name: "Edit device profile" }).tap();
    await name.fill("Touch draft");
    await page.goForward();
    await expect(dialog).toBeVisible();
    await expect(page).toHaveURL(/\/devices$/);
    for (let i = 0; i < 4; i++) {
      await name.evaluate((input) => {
        input.addEventListener("focus", () => history.forward(), {
          once: true,
        });
      });
      const upcoming = page.waitForEvent("framenavigated", (frame) =>
        frame.url().endsWith("/internet"),
      );
      await dialog.getByText("Stay on this page").tap();
      await upcoming;
      await expect(page).toHaveURL(/\/devices$/);
      await expect(dialog).toBeVisible();
      await expect(name).toHaveValue("Touch draft");
    }
    await dialog.getByText("Discard changes and continue").tap();
    await expect(page.locator("h1")).toHaveText("Internet");
    expect(state.writes).toBe(0);
  });
});

test("production overview keeps one polling cycle across navigation, language and visibility", async ({
  page,
}) => {
  const paths: string[] = [];
  const operation = "/api/config/operation";
  const dashboard = "/api/dashboard/overview";
  const wan = "/api/network/wan/profile";
  await page.clock.install();
  await page.route("**/api/auth/session", (route) =>
    route.fulfill({
      json: { authenticated: true, must_change_password: false },
    }),
  );
  await page.route("**/api/dashboard/overview", (route) =>
    route.fulfill({ json: { points: [], version: "fixture" } }),
  );
  await page.route("**/api/network/wan/profile", (route) =>
    route.fulfill({ status: 503, json: {} }),
  );
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/")) paths.push(path);
  });
  const samples = () => paths.filter((path) => path === dashboard).length;
  await page.goto("/");
  await expect(
    page.getByText("Waiting for the first saved measurement."),
  ).toBeVisible();
  for (let i = 1; i <= 3; i++) {
    await page.clock.fastForward(30000);
    await expect.poll(samples).toBe(i + 1);
    await expect
      .poll(() => paths.filter((path) => path === wan).length)
      .toBe(0);
  }
  expect(
    paths.filter(
      (path) =>
        ![
          dashboard,
          operation,
          wan,
          "/api/auth/session",
          "/api/network/transaction",
        ].includes(path),
    ),
  ).toEqual([]);
  // One recovery read at login, no background file polling on Overview.
  expect(paths.filter((path) => path === operation)).toHaveLength(1);
  await page.getByRole("link", { name: "LAN", exact: true }).click();
  await expect(page.locator("h1")).toHaveText("LAN");
  await page.clock.fastForward(30000);
  expect(samples()).toBe(4);
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(
    page.getByText("Waiting for the first saved measurement."),
  ).toBeVisible();
  await page.getByLabel("Language").selectOption("ru");
  await page.getByLabel("Язык").selectOption("en");
  expect(samples()).toBe(5);
  async function visibility(hidden: boolean) {
    await page.evaluate((hidden) => {
      Object.defineProperty(document, "hidden", {
        value: hidden,
        configurable: true,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    }, hidden);
  }
  await visibility(true);
  const initialReads = paths.filter((path) => path === operation).length;
  await page.clock.fastForward(65000);
  expect(paths.filter((path) => path === operation)).toHaveLength(initialReads);
  expect(samples()).toBe(5);
  await visibility(false);
  await page.clock.fastForward(30000);
  await expect.poll(samples).toBe(6);
  expect(paths.filter((path) => path === wan)).toHaveLength(0);
});

test("late registry reads are aborted and a submitted write survives departure", async ({
  page,
}) => {
  const { name, link, state } = await deviceFixture(page);
  state.fail = false;
  await page.evaluate(() => {
    const network = window.fetch;
    window.fetch = (input, init) => {
      if (String(input).endsWith("/api/network/lan/devices")) {
        const method = init?.method ?? "GET";
        init?.signal?.addEventListener(
          "abort",
          () => (document.body.dataset[method.toLowerCase()] = "aborted"),
        );
      }
      return network(input, init);
    };
  });
  let release!: () => void;
  const waiting = new Promise<void>((resolve) => {
    release = resolve;
  });
  const device = "**/api/network/lan/devices";
  await page.route(device, async (route) => {
    await waiting;
    await route.fallback();
  });
  const read = page.waitForRequest(
    (r) => r.url().endsWith("/devices") && r.method() === "GET",
  );
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await read;
  await name.fill("New printer");
  const writing = page.waitForRequest((r) => r.method() === "PATCH");
  await page
    .getByRole("button", { name: "Save device profile", exact: true })
    .click();
  await writing;
  await link.click();
  await page
    .getByRole("dialog")
    .getByText("Discard changes and continue")
    .click();
  await expect(page.locator("h1")).toHaveText("Internet");
  await expect(page.locator("body")).toHaveAttribute("data-get", "aborted");
  const sent = page.waitForResponse(
    (r) => r.request().method() === "PATCH" && r.ok(),
  );
  release();
  await sent;
  expect(await page.locator("body").getAttribute("data-patch")).toBeNull();
  expect(state.writes).toBe(1);
  await expect(page.getByLabel("Device name", { exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "Devices", exact: true }).click();
  await expect(page.getByRole("button", { name: "New printer" })).toBeVisible();
  expect(state.writes).toBe(1);
});

test("ten fast transitions keep the same rollback timer despite delayed reads", async ({
  page,
}) => {
  const { state } = await deviceFixture(page);
  const banner = page.locator("section.pending-banner").getByRole("timer");
  await expect(banner).toBeVisible();
  await banner.evaluate((timer) => timer.setAttribute("data-original", "yes"));
  let release!: () => void;
  const blocked = new Promise<void>((resolve) => {
    release = resolve;
  });
  const paths = ["/api/network/firewall", "/api/network/lan/devices"];
  let completed = 0;
  for (const path of paths) {
    await page.route("**" + path, async (route) => {
      await blocked;
      await route.fallback();
      completed++;
    });
  }
  try {
    for (let i = 0; i < 10; i++) {
      const name = i % 2 === 0 ? "Firewall" : "Devices";
      const read = page.waitForRequest(
        (r) => r.method() === "GET" && r.url().endsWith(paths[i % 2]),
      );
      await page.getByRole("link", { name, exact: true }).click();
      await read;
      await expect(page.locator("h1")).toHaveText(name);
      await expect(banner).toHaveAttribute("data-original", "yes");
      await expect(banner).toBeVisible();
      await expect(page.getByRole("button", { name: "Printer" })).toHaveCount(
        0,
      );
    }
    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await expect(page.locator("h1")).toHaveText("Overview");
  } finally {
    release();
  }
  await expect.poll(() => completed).toBeGreaterThanOrEqual(10);
  await expect(
    page.getByRole("region", { name: "Device registry" }),
  ).toHaveCount(0);
  await expect(banner).toHaveAttribute("data-original", "yes");
  expect(state.writes).toBe(0);
});

test(
  "bulk DHCP preserves hidden rows and resolves a lost response by ID",
  checkReservationBatch,
);

test(
  "settings file can be replaced without navigation and only a fresh preview is shown",
  checkSettingsFile,
);

test("opened sections keep a single live editor across tabs, history and rotation", async ({
  page,
}, info) => {
  const { name, state } = await deviceFixture(page);
  const strip = page.locator(".open-sections");
  const tabs = strip.locator("a");
  const nav = page.locator("#page-navigation");
  const title = page.locator("main h1");
  const warning = page.getByRole("dialog", { name: "Unsaved changes" });
  const timer = page.locator("#network-transaction [role=timer]");
  const sentinel = "Pending workstation draft";
  const close = strip.getByRole("button", { name: "Close section Devices" });
  const layout = page.getByLabel("Panel layout");
  await layout.selectOption("workstation");
  await expect(tabs).toHaveCount(1);
  await nav.locator('[href="/containers"]').click();
  await nav.locator('[href="/devices"]').click();
  await expect(title).toHaveText("Devices");
  await expect(tabs).toHaveCount(2);
  await page.getByRole("button", { name: "Printer" }).click();
  await page.getByRole("button", { name: "Edit device profile" }).click();
  await name.fill(sentinel);
  await timer.evaluate((el) => el.setAttribute("data-probe", "same"));
  const remain = async () => {
    await expect(warning).toBeVisible();
    await warning.getByText("Stay on this page").click();
    await expect(warning).toHaveCount(0);
    await expect(name).toHaveValue(sentinel);
    await expect(name).toBeFocused();
    await expect(timer).toHaveAttribute("data-probe", "same");
    await expect(tabs).toHaveCount(2);
    expect(state.writes).toBe(0);
  };
  await close.press("Enter");
  await expect(warning).toBeVisible();
  await expect(timer).not.toHaveText((await timer.textContent())!);
  await remain();
  await strip.locator('[href="/containers"]').click();
  await remain();
  // First Back docks the same editor inside the card without leaving Devices.
  await page.goBack();
  await expect(page.locator("#selected-device .profile-editor")).toBeVisible();
  await expect(name).toHaveValue(sentinel);
  await expect(warning).toHaveCount(0);
  await page.goBack();
  await remain();
  await page.getByRole("button", { name: "Laptop" }).click();
  await remain();
  await page.locator(".work-search").click();
  await page.locator(".section-search input").fill("internet");
  await page.locator(".section-search input").press("Enter");
  await remain();
  await page.getByLabel("Language").selectOption("ru");
  await expect(strip.locator("[aria-current]")).toHaveText("Устройства");
  await expect(page.getByLabel("Имя устройства", { exact: true })).toHaveValue(
    sentinel,
  );
  if (info.project.name === "chromium") {
    await page.setViewportSize({ width: 1440, height: 900 });
    await nav.evaluate((el) => (el.scrollTop = 0));
    await page.screenshot({ path: info.outputPath("open-tabs-ru.png") });
  }
  await page.getByLabel("Язык").selectOption("en");
  await page.setViewportSize({ width: 390, height: 844 });
  const more = page
    .locator(".pocket-bar")
    .getByRole("button", { name: "Opened" });
  await more.click();
  await expect(tabs).toHaveCount(2);
  await close.click();
  await remain();
  await page.locator(".navigation-toggle").click();
  await nav.locator('[href="/vpn"]').click();
  await remain();
  await more.click();
  await strip.locator('[href="/containers"]').click();
  await remain();
  await more.click();
  await strip.getByRole("button", { name: "Close section Containers" }).click();
  await expect(tabs).toHaveCount(1);
  await expect(tabs).toBeFocused();
  await expect(warning).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(tabs).toHaveCount(1);
  await expect(name).toHaveValue(sentinel);
  await close.click();
  await warning.getByText("Discard changes and continue").click();
  await expect(title).toHaveText("Overview");
  await expect(name).toHaveCount(0);
  await expect(tabs).toHaveCount(1);
  await expect(strip.locator("button")).toHaveCount(0);
  await page.goBack();
  await expect(title).toHaveText("Devices");
  await page.goForward();
  await expect(title).toHaveText("Overview");
  await expect(tabs).toHaveCount(2);
  await strip.locator('[href="/devices"]').click();
  await expect(title).toHaveText("Devices");
  await close.click();
  await expect(title).toHaveText("Overview");
  await expect(tabs).toHaveCount(1);
  expect(state.writes).toBe(0);
  expect(
    await page.evaluate(() =>
      JSON.stringify([history.state, localStorage, sessionStorage]),
    ),
  ).not.toContain(sentinel);
});

test("read states and isolated POST follow the visible route only", checkRead);

test(
  "object inspector follows keys and returns to a row or filter",
  checkObjects,
);

test(
  "profile editor verifies writes and retains an uncertain draft",
  checkProfile,
);

test("pinned operation links preserve network and file owners", checkStrip);
test(
  "registry keeps zone and MAC across reorder, conflict and disappearance",
  checkRegistry,
);

test(
  "history rejects shifted buckets and confirms target changes by readback",
  checkHistory,
);

test(
  "system monitor shares the sampled sources and separates gaps from zero",
  checkMonitor,
);

test("Firewall zones, explicit client routes and safe decisions", async ({
  page,
}, info) => {
  test.setTimeout(95000);
  await checkFirewallZones({ page }, info);
});

test("Rule table preserves drafts, validates ranges and protects decisions", async ({
  page,
}, info) => {
  test.setTimeout(95000);
  await checkFirewallRules({ page }, info);
});

test("IGD keeps leases and permissions scoped across both views", async ({
  page,
}, info) => {
  test.setTimeout(95000);
  await checkIGD({ page }, info);
});

test("routing keeps lookup and confirmation scoped to a current profile", async ({
  page,
}, info) => {
  await checkRoutingPage({ page }, info);
});

test("path copy and isolated reserve preserve separate scopes", async ({
  page,
}, info) => {
  await pathsCheck({ page }, info);
});

test(
  "WireGuard client verifies the file before preparing and keeps the block on conflict",
  vpnClientCheck,
);

test(
  "WireGuard server scopes peers, confirms revocation and closes on conflict",
  vpnServerCheck,
);

test(
  "Proxy separates batch checks, draft selection and observed profile revisions",
  proxyCheck,
);
