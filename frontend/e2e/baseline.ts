import {
  expect,
  type Locator,
  type Page,
  type TestInfo,
} from "@playwright/test";

// Only called from the isolated review fixtures, never the real router suite.
export async function captureBaseline(
  page: Page,
  info: TestInfo,
  name: string,
  target?: Locator,
) {
  if (info.project.name !== "chromium") return;
  const initial = page.viewportSize()!;
  const choice = page.locator(".panel-choice select");
  try {
    for (const [width, height] of [
      [1440, 900],
      [390, 844],
    ]) {
      await page.setViewportSize({ width, height });
      await target?.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: info.outputPath(`${name}-${width}.png`),
        animations: "disabled",
      });
      await choice.selectOption("workstation");
      if (target) await target.scrollIntoViewIfNeeded();
      else await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({
        path: info.outputPath(`preview-${name}-${width}.png`),
        animations: "disabled",
      });
      if (width === 390) {
        const toolbar = page.locator(".topbar");
        const actions = page.locator(".pocket-bar");
        await expect(toolbar).toBeInViewport({ ratio: 1 });
        await expect(actions).toBeInViewport({ ratio: 1 });
        expect(await page.evaluate(() => window.scrollY)).toBe(0);
      }
      await choice.selectOption("classic");
      await choice.blur();
    }
  } finally {
    await page.setViewportSize(initial);
  }
}
