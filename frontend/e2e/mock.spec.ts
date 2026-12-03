import { expect, test } from "@playwright/test";

test("legacy panels stay visible when dashboard loading fails and recovers", async ({
  page,
}) => {
  let unavailable = true;
  await page.route(/\/api\//, async (route) => {
    if (new URL(route.request().url()).pathname === "/api/dashboard") {
      await route.fulfill({ status: unavailable ? 503 : 401, json: {} });
    } else {
      await route.fulfill({ status: 401, json: {} });
    }
  });
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Router status" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Static IPv4 settings" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Choose WAN and LAN ports" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Open dashboard" }).click();
  await expect(
    page.getByText("Dashboard data is unavailable. Retrying…"),
  ).toBeVisible();
  unavailable = false;
  await page.getByRole("button", { name: "Close dashboard" }).click();
  await page.getByRole("button", { name: "Open dashboard" }).click();
  await expect(
    page.getByRole("region", { name: "Dashboard" }).getByRole("button", {
      name: "Sign in",
      exact: true,
    }),
  ).toBeVisible();
  if (process.env.B5_E2E_PROVE_FAILURE) {
    throw new Error("intentional diagnostic probe");
  }
});
