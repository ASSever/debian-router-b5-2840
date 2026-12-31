import { expect, type Page, type TestInfo } from "@playwright/test";
import { measureTargets } from "./touchAudit";

export async function checkProfile({ page }: { page: Page }, info: TestInfo) {
  let current = {
    name: "Studio",
    comment: "",
    zone: "lan",
    mac: "02:00:00:00:00:10",
    offline_after_minutes: 15,
    revision: 3,
    addresses: [],
    presence: "observed",
  };
  let mode = "normal";
  let writes = 0;
  const pause: { sending?: Promise<void>; reading?: Promise<void> } = {};
  let release!: () => void;
  let finish!: () => void;
  let failRead = false;
  const urls: string[] = [];
  page.on("request", (r) => urls.push(r.url()));
  await page.route("**/api/auth/session", (r) =>
    r.fulfill({ json: { authenticated: true, must_change_password: false } }),
  );
  await page.route("**/api/network/lan/reservations", (route) =>
    route.fulfill({ json: { zone: "lan", entries: [], managed: true } }),
  );
  await page.route("**/api/network/lan/devices", async (r) => {
    if (r.request().method() === "GET") {
      await pause.reading;
      if (failRead) return r.fulfill({ status: 503, json: {} });
      return r.fulfill({
        json: {
          stale: false,
          truncated: false,
          unavailable: [],
          observed_at: null,
          devices: [current],
        },
      });
    }
    expect(r.request().method()).toBe("PATCH");
    writes++;
    const draft = r.request().postDataJSON();
    expect(draft.revision).toBe(current.revision);
    await pause.sending;
    if (mode === "invalid")
      return r.fulfill({
        status: 400,
        json: { error: "invalid_device_profile" },
      });
    if (mode === "conflict") {
      current = {
        ...current,
        name: "New owner",
        revision: current.revision + 1,
      };
      return r.fulfill({
        status: 409,
        json: { error: "device_revision_conflict" },
      });
    }
    current = { ...current, ...draft, revision: current.revision + 1 };
    if (mode === "lost") return r.abort();
    const response = { ...current };
    if (mode === "replaced")
      current = {
        ...current,
        name: "Another editor",
        revision: current.revision + 1,
      };
    if (mode === "missing") failRead = true;
    return r.fulfill({ json: response });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/devices");
  await page.getByLabel("Panel layout").selectOption("workstation");
  await page.getByRole("button", { name: "Studio", exact: true }).click();
  const card = page.locator(".profile-inspector");
  const edit = card.getByRole("button", { name: "Edit device profile" });
  await edit.click();
  const submit = page.getByRole("button", {
    name: "Save device profile",
    exact: true,
  });
  const form = card.locator("form").filter({ has: submit });
  const name = form.getByLabel("Device name", { exact: true });
  const minutes = form.getByRole("spinbutton");
  const summary = form.getByRole("alert");
  const note = form.getByLabel("Device comment", { exact: true });
  await minutes.clear();
  await submit.click();
  expect(writes).toBe(0);
  await expect(minutes).toHaveValue("");
  await expect(minutes).toHaveAttribute("aria-invalid", "true");
  await expect(summary).toContainText("Required field");
  await expect(form.locator(".field-note")).toHaveText("Required field");
  await minutes.fill("10081");
  await submit.click();
  await expect(summary).toContainText("Outside limits");
  await expect(minutes).toBeFocused();
  expect(writes).toBe(0);
  await minutes.fill("0");
  const marker = "local-only-ref-31";
  await note.fill(marker);
  await page.keyboard.press("Control+k");
  const search = page.locator(".section-search input");
  await search.fill(marker);
  await expect(page.locator(".section-search a")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(form).toBeVisible();
  expect(
    await page.evaluate(() =>
      JSON.stringify([history.state, sessionStorage, localStorage]),
    ),
  ).not.toContain(marker);
  expect(urls.join(" ")).not.toContain(marker);
  await note.clear();
  mode = "invalid";
  await submit.click();
  await expect(summary).toContainText("Check the name");
  await expect(minutes).toHaveValue("0");
  expect(writes).toBe(1);

  mode = "normal";
  pause.sending = new Promise<void>((r) => {
    release = r;
  });
  pause.reading = new Promise<void>((r) => {
    finish = r;
  });
  await form.evaluate((el) => {
    const f = el as HTMLFormElement;
    f.requestSubmit();
    f.requestSubmit();
  });
  await expect(form).toContainText("Sending profile");
  await expect(submit).toBeDisabled();
  await expect.poll(() => writes).toBe(2);
  release();
  await expect(form).toContainText("Reading the saved profile");
  await expect(card).not.toContainText("Profile saved");
  finish();
  await expect(card).toContainText("Profile saved and verified at revision 4.");
  expect(writes).toBe(2);
  await edit.click();
  await expect(minutes).toHaveValue("0");
  await name.fill("Office");
  mode = "conflict";
  await submit.click();
  await expect(summary).toContainText("device profile changed");
  await expect(name).toHaveValue("Office");
  await expect(submit).toBeDisabled();
  const reopen = form.getByRole("button", {
    name: "Discard draft and edit current profile",
  });
  await reopen.click();
  await expect(name).toHaveValue("New owner");
  await note.fill("Old draft");
  current = { ...current, name: "New version", revision: 6 };
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(summary).toContainText("device profile changed");
  await expect(note).toHaveValue("Old draft");
  await expect(submit).toBeDisabled();
  expect(writes).toBe(3);
  await reopen.click();
  await name.fill("Two revisions");
  mode = "replaced";
  await submit.click();
  await expect(summary).toContainText("device profile changed");
  await expect(card).not.toContainText("Profile saved");
  await reopen.click();
  await expect(name).toHaveValue("Another editor");

  mode = "lost";
  await note.fill("Test note");
  await submit.click();
  await expect(summary).toContainText("Save not confirmed");
  await expect(submit).toBeDisabled();
  await expect(note).toHaveValue("Test note");
  await expect(card).not.toContainText("Profile saved");
  expect(writes).toBe(5);
  await reopen.click();
  await note.fill("Printer · two sided");
  mode = "missing";
  await submit.click();
  await expect(summary).toContainText("Save not confirmed");
  await expect(submit).toBeDisabled();
  await expect(reopen).toHaveCount(0);
  failRead = false;
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(reopen).toBeVisible();
  await expect(submit).toBeDisabled();
  await reopen.click();
  await expect(note).toHaveValue("Printer · two sided");
  await minutes.fill("12000");
  await submit.click();
  await expect(summary).toContainText("Outside limits");
  await page.locator(".locale-control select").selectOption("ru");
  const editor = card.locator(".profile-editor");
  for (const [width, height] of [
    [1440, 900],
    [1024, 768],
    [768, 900],
    [390, 844],
    [360, 740],
    [320, 740],
    [844, 390],
  ]) {
    await page.setViewportSize({ width, height });
    await editor.scrollIntoViewIfNeeded();
    await expect(editor.getByRole("alert")).toContainText("Вне диапазона");
    expect(await page.evaluate(measureTargets)).toMatchObject({
      small: 0,
      covered: 0,
      overlaps: 0,
      excess: 0,
    });
    if (info.project.name === "chromium" && (width === 1440 || width === 390)) {
      await page.screenshot({
        path: info.outputPath("editor-ru-" + width + ".png"),
      });
    }
  }
  expect(writes).toBe(6);
}
