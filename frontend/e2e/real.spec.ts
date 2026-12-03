import { randomBytes } from "node:crypto";
import { expect, test, type Locator } from "@playwright/test";

async function enterPassword(field: Locator, password: string) {
  try {
    await field.fill(password);
  } catch {
    throw new Error("Unable to populate the password field");
  }
}

test("local HTTPS API enforces login, password change and logout", async ({
  page,
}) => {
  const initial = process.env.B5_E2E_INITIAL;
  if (!initial)
    throw new Error("The isolated administrator fixture is required");
  const newPassword = randomBytes(24).toString("base64url");
  await page.goto("/");
  const dashboardStatus = () =>
    page.evaluate(async () => (await fetch("/api/dashboard")).status);
  expect(await dashboardStatus()).toBe(401);
  await page.getByRole("button", { name: "Open dashboard" }).click();
  const dashboard = page.getByRole("region", { name: "Dashboard" });
  const password = dashboard.getByLabel("Administrator password");
  const signIn = dashboard.getByRole("button", {
    name: "Sign in",
    exact: true,
  });

  await enterPassword(password, randomBytes(24).toString("base64url"));
  await signIn.click();
  await expect(dashboard.getByText("Sign-in failed.")).toBeVisible();
  expect(await dashboardStatus()).toBe(401);
  await expect(
    dashboard.getByRole("button", { name: "Download backup" }),
  ).toHaveCount(0);

  await enterPassword(password, initial);
  await signIn.click();
  await expect(dashboard.getByLabel("New password")).toBeVisible();
  expect(await dashboardStatus()).toBe(403);
  await enterPassword(password, initial);
  await enterPassword(dashboard.getByLabel("New password"), newPassword);
  await dashboard.getByRole("button", { name: "Change password" }).click();
  await expect(signIn).toBeVisible();
  expect(await dashboardStatus()).toBe(401);
  await enterPassword(password, newPassword);
  await signIn.click();
  const signOut = dashboard.getByRole("button", {
    name: "Sign out",
    exact: true,
  });
  await expect(signOut).toBeVisible();
  expect(await dashboardStatus()).toBe(200);
  await expect(
    page.getByRole("heading", { name: "Static IPv4 settings" }),
  ).toBeVisible();
  await signOut.click();
  await expect(signIn).toBeVisible();
  expect(await dashboardStatus()).toBe(401);
});
