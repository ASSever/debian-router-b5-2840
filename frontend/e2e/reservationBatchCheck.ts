import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkReservationBatch(
  { page }: { page: Page },
  info: TestInfo,
) {
  const path = "/api/network/lan/reservations";
  const first = { mac: "02:00:00:00:00:02", address: "192.0.2.20" };
  const second = { mac: "02:00:00:00:00:01", address: "192.0.2.21" };
  const final = [
    { ...first, address: "192.0.2.30" },
    { ...second, address: "192.0.2.31" },
  ];
  const revision = "a".repeat(64);
  const batch = { expected_zone: "lan", mode: "merge", items: final };
  const invalid = [
    first,
    { ...second, address: first.address },
    { mac: "02:00:00:00:00:03", address: "192.0.2.999" },
  ];
  let id = "";
  let checks = 0;
  let decisions = 0;
  const writes: string[] = [];
  await page.route("**/api/**", (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (req.method() !== "GET") writes.push(url.pathname);
    switch (url.pathname) {
      case "/api/auth/session":
        return route.fulfill({
          json: { authenticated: true, must_change_password: false },
        });
      case "/api/network/transaction":
        return route.fulfill({
          json: {
            server_time: new Date().toISOString(),
            can_confirm: false,
            transaction: null,
          },
        });
      case path:
        return route.fulfill({
          json: {
            managed: true,
            zone: "lan",
            entries: id ? final : [first, second],
          },
        });
      case path + "/import":
        expect(req.postDataJSON()).toEqual({ items: invalid });
        return route.fulfill({ json: { items: invalid } });
      case path + "/preview": {
        if (id) {
          expect(req.postDataJSON()).toEqual({ ...batch, items: invalid });
          return route.fulfill({
            status: 422,
            json: {
              valid: false,
              zone: "lan",
              id_prefix: "2".repeat(16),
              revision,
              mode: "merge",
              final: null,
              rows: invalid.map((row, i) => ({
                ...row,
                index: i + 1,
                source: "items",
                action: "conflict",
                error: i === 2 ? "invalid_ipv4" : "duplicate_ip",
              })),
            },
          });
        }
        expect(req.postDataJSON()).toEqual(batch);
        checks++;
        return route.fulfill({
          json: {
            valid: true,
            zone: "lan",
            id_prefix: "1".repeat(16),
            revision,
            mode: "merge",
            final,
            rows: final.map((row, i) => ({
              ...row,
              index: i + 1,
              source: "items",
              action: "change",
              before: [first, second][i].address,
            })),
          },
        });
      }
      case path + "/batch":
        if (req.method() === "POST") {
          expect(checks).toBe(1);
          id = req.postDataJSON().id;
          expect(id).toMatch(/^1{16}[a-f0-9]{32}$/);
          expect(req.postDataJSON()).toEqual({ id, revision, batch });
          return route.abort();
        }
        expect(url.searchParams.get("id")).toBe(id);
        decisions++;
        return route.fulfill({
          json:
            decisions === 1
              ? { id, stage: "applying" }
              : {
                  id,
                  stage: "confirmed",
                  changed: true,
                  revision: "b".repeat(64),
                },
        });
    }
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  await page.goto("/devices");
  await page.getByRole("combobox", { name: "Language" }).selectOption("ru");
  await page.setViewportSize({ width: 390, height: 840 });
  const open = page.getByRole("button", {
    name: "Массовое редактирование DHCP",
  });
  await expect(open).toBeEnabled();
  await open.press("Enter");
  const area = page.getByRole("region", {
    name: "Массовое редактирование DHCP",
  });
  const button = (name: string) =>
    area.getByRole("button", { name, exact: true });
  await expect(area).toBeFocused();
  for (const item of [first, second])
    await area.getByRole("checkbox", { name: new RegExp(item.mac) }).check();
  await button("Изменить выбранные (2)").click();
  await area.getByLabel("Сортировать по MAC").check();
  for (const [index, row] of final.entries())
    await area.getByLabel("IPv4 · строка " + (index + 1)).fill(row.address);
  await area.getByLabel("Фильтр по адресам").fill(final[0].address);
  await expect(area.getByText("Скрыто строк черновика (1)")).toBeVisible();
  await button("Проверить весь список").click();
  await expect(
    area.getByText("Добавить 0 · Изменить 2 · Удалить 0"),
  ).toBeVisible();
  const apply = button("Применить изменения (2)");
  await expect(apply).toBeDisabled();
  for (const width of [320, 390, 768, 1280]) {
    await page.setViewportSize({ width, height: 840 });
    expect(
      await area.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    ).toBe(true);
  }
  await area
    .getByLabel("Подтверждаю указанные изменения адресов и удаления.")
    .check();
  await apply.click();
  await expect(area.getByRole("alert")).toContainText("Результат неизвестен");
  await expect(apply).toHaveCount(0);
  await expect(button("Закрыть редактор")).toBeDisabled();
  await expect(area.getByText(id, { exact: true })).toBeVisible();
  await button("Проверить результат операции").click();
  await expect(area.getByRole("status")).toContainText("Обновите аренды DHCP");
  await expect(area.locator(".batch-row")).toHaveCount(0);
  expect(decisions).toBe(2);
  expect(writes).toEqual([path + "/preview", path + "/batch"]);
  await button("Закрыть редактор").click();
  await expect(open).toBeFocused();
  await page.evaluate(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.reload();
  await page.getByText("Результат партии по ID", { exact: true }).click();
  const lookup = page.locator(".batch-recovery");
  await lookup.locator("input").fill("invalid");
  await expect(lookup.getByRole("button")).toBeDisabled();
  await lookup.locator("input").fill(id);
  await lookup.getByRole("button").click();
  await expect(lookup.getByRole("status")).toContainText("Запись подтверждена");
  expect(decisions).toBe(3);
  expect(writes).toEqual([path + "/preview", path + "/batch"]);
  await lookup.locator("input").fill("0".repeat(48));
  await expect(lookup.getByRole("status")).toBeEmpty();
  await open.click();
  const file = area.locator('input[type="file"]');
  await file.setInputFiles({
    name: "empty.json",
    mimeType: "application/json",
    buffer: Buffer.alloc(0),
  });
  await expect(area.getByRole("alert")).toContainText("Выберите файл B5");
  expect(writes).toHaveLength(2);
  await file.setInputFiles({
    name: "list.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({ items: invalid })),
  });
  await expect(area.locator(".batch-row")).toHaveCount(3);
  await area.getByLabel("Фильтр по адресам").fill(first.address);
  await button("Проверить весь список").click();
  const table = area.locator(".batch-review table");
  await expect(table.locator("tbody tr")).toHaveCount(3);
  await expect(table.getByText("Этот IPv4-адрес повторяется.")).toHaveCount(2);
  await expect(
    table.getByText("Введите адрес IPv4 без ведущих нулей."),
  ).toBeVisible();
  await expect(area.locator(".batch-apply")).toHaveCount(0);
  for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
    await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
    await area
      .locator(".batch-review")
      .evaluate((el) => el.scrollIntoView({ block: "start" }));
    await expect
      .poll(() => page.evaluate(measureTargets))
      .toMatchObject({
        small: 0,
        overlaps: 0,
        covered: 0,
        excess: 0,
      });
    if (info.project.name === "chromium" && [390, 1440].includes(width)) {
      await page.screenshot({
        path: info.outputPath("batch-ru-" + width + ".png"),
      });
    }
  }
  await button("Исправить строку 3").click();
  await expect(area.getByLabel("IPv4 · строка 3")).toBeFocused();
  expect(writes).toEqual([
    path + "/preview",
    path + "/batch",
    path + "/import",
    path + "/preview",
  ]);
}
