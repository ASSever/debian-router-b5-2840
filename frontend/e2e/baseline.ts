import type { Locator, Page, TestInfo } from "@playwright/test";

// Only called from the isolated review fixtures, never the real router suite.
export async function captureBaseline(
  page: Page,
  info: TestInfo,
  name: string,
  target?: Locator,
) {
  if (info.project.name !== "chromium") return;
  const initial = page.viewportSize()!;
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
    }
  } finally {
    await page.setViewportSize(initial);
  }
}
