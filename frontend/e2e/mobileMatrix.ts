import type { Page } from "@playwright/test";

// Always obtain paths from the rendered registry. Each case names a landmark
// present even when the API has no data and a safe action on a populated B5.
export const mobileCases: Record<
  string,
  {
    panel: string;
    action: string;
    kind: "text" | "chart" | "refresh" | "edit" | "read" | "choose" | "link";
  }
> = {
  "/": {
    panel: ".dashboard-body",
    action: ".chart-values > summary",
    kind: "chart",
  },
  "/internet": {
    panel: ".port-card",
    action: 'main a[href="/diagnostics"]',
    kind: "link",
  },
  "/lan": {
    panel: "form.static-wan-form",
    action:
      "form.static-wan-form .static-wan-field input:enabled:not([type=checkbox])",
    kind: "text",
  },
  "/devices": {
    panel: ".ui-page .igd",
    action: "main input[type=search]",
    kind: "text",
  },
  "/firewall": {
    panel: ".ui-page .igd",
    action: ".igd .igd-head button",
    kind: "refresh",
  },
  "/routing": {
    panel: ".ui-page .panel-read",
    action: ".ui-page .panel-read button",
    kind: "refresh",
  },
  "/proxy": {
    panel: "#proxy-subscription-title",
    action: "form.static-wan-form .static-wan-field input",
    kind: "text",
  },
  "/vpn": {
    panel: ".vpn-panel",
    action: ".vpn-panel > button.refresh-button",
    kind: "refresh",
  },
  "/monitoring": {
    panel: ".dashboard-body",
    action: ".chart-values > summary",
    kind: "chart",
  },
  "/services": {
    panel: ".dashboard-body",
    action: ".dashboard-services",
    kind: "read",
  },
  "/ddns": {
    panel: '[aria-label="DDNS"]',
    action: '[data-add="ddns"]',
    kind: "edit",
  },
  "/mqtt": {
    panel: '[aria-label="MQTT"]',
    action: '[data-edit="mqtt"]',
    kind: "edit",
  },
  "/containers": {
    panel: '[aria-label="Docker"]',
    action: "[data-portainer]",
    kind: "read",
  },
  "/diagnostics": {
    panel: "[data-probe-panel]",
    action: 'select[name="probe-operation"]',
    kind: "choose",
  },
  "/system": {
    panel: "#settings-file",
    action: "#settings-file select",
    kind: "choose",
  },
};

export function requireCoverage(
  paths: string[],
  cases: typeof mobileCases = mobileCases,
) {
  for (const path of paths) {
    if (!Object.hasOwn(cases, path))
      throw new Error("Missing mobile scenario: " + path);
    const item = cases[path];
    if (!item.panel.trim() || !item.action.trim())
      throw new Error("Missing panel or action: " + path);
  }
  if (
    new Set(paths).size !== paths.length ||
    Object.keys(cases).some((path) => !paths.includes(path))
  )
    throw new Error("Mobile scenarios differ from the navigation registry");
}

export async function registeredPages(page: Page) {
  const nav = page.locator("#page-navigation a");
  await nav.first().waitFor({ state: "attached" });
  const routes = await nav.evaluateAll((links) =>
    links.map((el) => ({
      path: el.getAttribute("href")!,
      title: el.textContent!.trim(),
    })),
  );
  requireCoverage(routes.map((row) => row.path));
  return routes;
}

// For an installed panel with real data. Only local edits and GETs may be used.
// The caller owns sign-in, read-only transport restrictions and sign-out.
export async function exerciseMobile(page: Page, path: string, touch: boolean) {
  const item = mobileCases[path];
  const panel = page.locator(item.panel).first();
  await panel.waitFor();
  const action = page.locator(item.action).first();
  await action.waitFor();
  const activate = async (target: typeof action) => {
    if (touch) await target.tap();
    else await target.press("Enter");
  };
  await action.scrollIntoViewIfNeeded();
  if (item.kind === "read") {
    if (
      !(await action.evaluate(
        (el) =>
          !!el.textContent?.trim() && el.scrollWidth <= el.clientWidth + 1,
      ))
    )
      throw new Error("read-width");
  } else if (item.kind === "chart") {
    await activate(action);
    const region = page.locator(".chart-values[open] .data-scroll").first();
    await region.locator("tbody tr").first().waitFor();
    await region.focus();
    if (
      !(await region.evaluate((el) => {
        const n = el.scrollWidth - el.clientWidth;
        el.scrollLeft = n;
        return document.activeElement === el && Math.abs(el.scrollLeft - n) < 2;
      }))
    )
      throw new Error("chart-scroll");
    await activate(action);
    await region.waitFor({ state: "hidden" });
  } else if (item.kind === "edit") {
    await activate(action);
    const form = panel.locator("form").first();
    await form.waitFor();
    if (!(await form.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)))
      throw new Error("edit-width");
    await activate(
      form.locator(".dashboard-actions button[type=button]").last(),
    );
    await form.waitFor({ state: "hidden" });
  } else if (item.kind === "link") {
    if ((await action.getAttribute("href")) !== "/diagnostics")
      throw new Error("wrong-link");
    await activate(action);
    await page.waitForURL("**/diagnostics");
    await page.goBack();
    await panel.waitFor();
  } else if (item.kind === "choose") {
    const old = await action.evaluate(
      (el) => (el as HTMLSelectElement).selectedIndex,
    );
    const other = old === 0 ? 1 : 0;
    await action.selectOption({ index: other });
    if (
      (await action.evaluate(
        (el) => (el as HTMLSelectElement).selectedIndex,
      )) !== other
    )
      throw new Error("choice");
    await action.selectOption({ index: old });
  } else if (item.kind === "text") {
    if (touch) await action.tap();
    else await action.focus();
    if (!(await action.evaluate((el) => document.activeElement === el)))
      throw new Error("field-focus");
  } else {
    const endpoint =
      path === "/vpn"
        ? "/api/vpn/status"
        : path === "/firewall"
          ? "/api/network/firewall/igd"
          : "/api/network/firewall";
    const [response] = await Promise.all([
      page.waitForResponse(
        (r) =>
          new URL(r.url()).pathname === endpoint &&
          r.request().method() === "GET",
      ),
      activate(action),
    ]);
    if (!response.ok()) throw new Error("refresh-status");
  }
}
