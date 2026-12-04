import { randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

function admin(page: Page) {
  return page.getByRole("region", { name: "Administrator session" });
}

async function signIn(page: Page, password: string) {
  try {
    await admin(page)
      .getByLabel("Administrator password", { exact: true })
      .fill(password);
  } catch {
    throw new Error("Unable to populate the password field");
  }
  await admin(page)
    .getByRole("button", { name: "Sign in", exact: true })
    .click();
}

async function replacePassword(
  page: Page,
  current: string,
  replacement: string,
) {
  const panel = admin(page);
  try {
    await panel.getByLabel("Current administrator password").fill(current);
    await panel.getByLabel("New password").fill(replacement);
  } catch {
    throw new Error("Unable to populate the password change form");
  }
  await panel
    .getByRole("button", { name: "Change password", exact: true })
    .click();
}

async function expectProtected(page: Page, visible: boolean) {
  const dashboard = page.getByRole("region", { name: "Dashboard" });
  const wizard = page.getByRole("region", { name: "Choose WAN and LAN ports" });
  await expect(
    dashboard.getByRole("button", { name: "Download backup" }),
  ).toHaveCount(visible ? 1 : 0);
  await expect(
    wizard.getByRole("button", { name: "Refresh ports" }),
  ).toHaveCount(visible ? 1 : 0);
  await expect(
    page.getByLabel("IPv4 address / prefix", { exact: true }),
  ).toHaveCount(visible ? 1 : 0);
  await expect(page.getByLabel("PPPoE password")).toHaveCount(visible ? 1 : 0);
}

test("one administrator session protects every section across two tabs", async ({
  page,
  context,
}) => {
  const initial = process.env.B5_E2E_INITIAL;
  if (!initial)
    throw new Error("The isolated administrator fixture is required");
  const password = randomBytes(24).toString("base64url");
  const replacement = randomBytes(24).toString("base64url");
  const peer = await context.newPage();
  const dashboardStatus = () =>
    page.evaluate(async () => (await fetch("/api/dashboard")).status);
  const interfaceStatus = () =>
    page.evaluate(async () => (await fetch("/api/network/interfaces")).status);
  for (const tab of [page, peer]) {
    await tab.goto("/");
    await tab.getByRole("button", { name: "Open dashboard" }).click();
    await expect(
      admin(tab).getByRole("button", { name: "Sign in", exact: true }),
    ).toBeVisible();
    await expect(
      tab.getByLabel("Administrator password", { exact: true }),
    ).toHaveCount(1);
    await expectProtected(tab, false);
  }
  expect(await dashboardStatus()).toBe(401);
  expect(await interfaceStatus()).toBe(401);

  await signIn(page, randomBytes(24).toString("base64url"));
  await expect(
    admin(page).getByText("The administrator password is incorrect."),
  ).toBeVisible();
  expect(await dashboardStatus()).toBe(401);

  await signIn(page, initial);
  await expect(admin(peer).getByLabel("New password")).toBeVisible();
  expect(await dashboardStatus()).toBe(403);
  expect(await interfaceStatus()).toBe(403);
  await replacePassword(page, initial, password);
  await expect(
    admin(peer).getByRole("button", { name: "Sign in", exact: true }),
  ).toBeVisible();
  expect(await interfaceStatus()).toBe(401);

  await signIn(page, password);
  for (const tab of [page, peer]) await expectProtected(tab, true);
  expect(await dashboardStatus()).toBe(200);
  expect(await interfaceStatus()).toBe(200);
  await peer.getByLabel("PPPoE password").fill("unsaved-fixture-input");
  await admin(page)
    .getByRole("button", { name: "Change password", exact: true })
    .click();
  await replacePassword(page, password, replacement);
  await expect(
    admin(peer).getByRole("button", { name: "Sign in", exact: true }),
  ).toBeVisible();
  for (const tab of [page, peer]) await expectProtected(tab, false);
  expect(await dashboardStatus()).toBe(401);

  await signIn(peer, replacement);
  for (const tab of [page, peer]) await expectProtected(tab, true);
  await expect(peer.getByLabel("PPPoE password")).toHaveValue("");
  await peer.getByRole("button", { name: "Close dashboard" }).click();
  await peer.getByRole("button", { name: "Open dashboard" }).click();
  await expectProtected(peer, true);

  for (const tab of [page, peer]) {
    expect(
      await tab.evaluate(
        () => localStorage.length === 0 && sessionStorage.length === 0,
      ),
    ).toBe(true);
  }
  await admin(page)
    .getByRole("button", { name: "Sign out", exact: true })
    .click();
  await expect(
    admin(peer).getByRole("button", { name: "Sign in", exact: true }),
  ).toBeVisible();
  for (const tab of [page, peer]) await expectProtected(tab, false);
  expect(await dashboardStatus()).toBe(401);
  expect(await interfaceStatus()).toBe(401);
});
