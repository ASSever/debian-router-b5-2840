import { expect, type Page } from "@playwright/test";

export async function checkSettingsFile({ page }: { page: Page }) {
  const requests: string[] = [];
  let attempt = 0;
  const receipt = "p1.1234567890." + "a".repeat(64);
  const selected = "change-again-" + "x".repeat(132) + ".yaml";
  await page.route("**/api/**", (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === "/api/auth/session")
      return route.fulfill({
        json: { authenticated: true, must_change_password: false },
      });
    if (url.pathname === "/api/config/compare") {
      requests.push(req.method() + " " + url.pathname);
      expect(req.headers()["content-type"]).toBe("application/yaml");
      expect(req.headers()["if-match"]).toBeUndefined();
      expect(req.postData()).toBe(attempt === 0 ? "schema: 3" : "schema: 1");
      attempt++;
      if (attempt === 1)
        return route.fulfill({
          status: 422,
          json: {
            issues: [
              {
                path: "schema",
                line: 2,
                column: 9,
                fix: "Исправьте версию.",
                fix_en: "Correct the version.",
              },
            ],
          },
        });
      return route.fulfill({
        headers: { ETag: JSON.stringify(receipt) },
        json: {
          mode: "preview",
          receipt,
          expires_at: new Date(Date.now() + 110000).toISOString(),
          deletions: 0,
          rows: [
            {
              number: 1,
              action: "change",
              owner: "system",
              path: "sections.services.system.hostname",
              before: "old-name",
              after: "new-name",
              risk: [],
              requires: [],
              restart: [],
              check: "system",
            },
          ],
        },
      });
    }
    if (req.method() !== "GET")
      requests.push(req.method() + " " + url.pathname);
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto("/system");
  const files = page.getByRole("region", {
    name: "Settings file",
    exact: true,
  });
  const check = files.getByRole("button", { name: "Check file", exact: true });
  const input = files.locator("input[type=file]");
  const history = await page.evaluate(() => window.history.length);
  await expect(check).toBeDisabled();
  await input.setInputFiles({
    name: selected,
    mimeType: "application/yaml",
    buffer: Buffer.from("schema: 3"),
  });
  await check.press("Enter");
  await expect(files.getByRole("alert")).toContainText("Line 2, column 9");
  expect(
    await files.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
  ).toBe(true);
  await page.setViewportSize({ width: 844, height: 390 });
  await expect(files.locator(".settings-name")).toContainText(selected);
  await page.getByRole("combobox", { name: "Language" }).selectOption("ru");
  await expect(
    page.locator(".settings-files").getByRole("alert"),
  ).toContainText("Исправьте версию.");
  const ru = page.getByRole("region", { name: "Файл настроек", exact: true });
  const chooser = page.waitForEvent("filechooser");
  await ru.getByRole("button", { name: "Заменить файл" }).press("Enter");
  await (
    await chooser
  ).setFiles({
    name: selected,
    mimeType: "application/yaml",
    buffer: Buffer.from("schema: 1"),
  });
  await expect(ru.getByRole("alert")).toHaveCount(0);
  await ru.getByRole("button", { name: "Проверить файл" }).press("Enter");
  await expect(ru.locator("[data-file-row]")).toHaveCount(1);
  await expect(ru.locator(".settings-result")).toBeFocused();
  await expect(ru.getByText("new-name")).toBeVisible();
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    expect(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth <=
          document.documentElement.clientWidth,
      ),
    ).toBe(true);
  }
  await ru.getByRole("button", { name: "Очистить выбор" }).press("Enter");
  await expect(
    ru.getByRole("button", { name: "Выбрать файл настроек" }),
  ).toBeFocused();
  await expect(ru.locator("[data-file-row]")).toHaveCount(0);
  expect(await page.evaluate(() => window.history.length)).toBe(history);
  expect(
    await page.evaluate(() =>
      JSON.stringify([
        window.history.state,
        location.href,
        localStorage,
        sessionStorage,
      ]),
    ),
  ).not.toContain(selected);
  expect(requests).toEqual([
    "POST /api/config/compare",
    "POST /api/config/compare",
  ]);
}
