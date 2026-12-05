import { expect, test } from "@playwright/test";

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
