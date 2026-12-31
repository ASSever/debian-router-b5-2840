import { expect, type Page } from "@playwright/test";
import { measureTargets } from "./touchAudit";

function contrast(foreground: string, background: string) {
  function luminance(color: string) {
    const [r, g, b] = color
      .match(/\d+/g)!
      .map(Number)
      .map((value) => {
        const component = value / 255;
        return component <= 0.04045
          ? component / 12.92
          : ((component + 0.055) / 1.055) ** 2.4;
      });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  const a = luminance(foreground);
  const b = luminance(background);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

export async function checkTheme({ page }: { page: Page }) {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/internet");
  const shell = page.locator(".page-shell");
  const choice = page.getByLabel("Panel layout");
  const heading = page.locator("h1");
  const original = await heading.evaluate((el) => getComputedStyle(el).font);
  await choice.selectOption("workstation");
  await expect(heading).toHaveCSS("font-size", "23px");
  await expect(shell).toHaveCSS("background-color", "rgb(14, 19, 27)");
  await expect(shell).toHaveCSS("font-size", "13px");
  const pairs = await shell.evaluate((el) => {
    const sample = document.createElement("span");
    el.append(sample);
    const pairs = [
      ["--color-ink", "--color-bg"],
      ["--color-muted", "--color-surface"],
      ["--color-muted", "--raised"],
      ["--color-green", "--color-green-bg"],
      ["--color-amber", "--color-amber-bg"],
      ["--color-red", "--color-red-bg"],
      ["--color-blue", "--menu"],
      ["--color-focus", "--color-selected"],
    ].map(([fg, bg]) => {
      sample.style.color = "var(" + fg + ")";
      sample.style.backgroundColor = "var(" + bg + ")";
      const style = getComputedStyle(sample);
      return { fg, bg, text: style.color, fill: style.backgroundColor };
    });
    sample.remove();
    return pairs;
  });
  for (const pair of pairs) {
    expect(
      contrast(pair.text, pair.fill),
      pair.fg + " on " + pair.bg,
    ).toBeGreaterThanOrEqual(4.5);
  }
  const submit = page.locator(".dashboard-login button[type=submit]");
  await expect(submit).toHaveCSS("color", "rgb(255, 255, 255)");
  for (const active of [false, true]) {
    if (active) await submit.hover();
    const [text, fill] = await submit.evaluate((el) => [
      getComputedStyle(el).color,
      getComputedStyle(el).backgroundColor,
    ]);
    expect(contrast(text, fill)).toBeGreaterThanOrEqual(4.5);
  }
  await choice.focus();
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Language")).toBeFocused();
  await expect(page.getByLabel("Language")).toHaveCSS("outline-style", "solid");
  for (const lang of ["en", "ru"]) {
    await page.locator(".locale-control select").selectOption(lang);
    for (const width of [1440, 1024, 768, 390, 360, 320]) {
      await page.setViewportSize({ width, height: 844 });
      await expect(page.locator("html")).toHaveAttribute("lang", lang);
      const geometry = await page.evaluate(measureTargets);
      expect(geometry, lang + " " + width).toMatchObject({
        small: 0,
        covered: 0,
        overlaps: 0,
        excess: 0,
      });
      if (width <= 760)
        await expect(page.locator(".dashboard-login input")).toHaveCSS(
          "font-size",
          "16px",
        );
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() =>
    document.documentElement.style.setProperty("zoom", "2"),
  );
  const skip = page.locator(".skip-navigation");
  await skip.press("Enter");
  await expect(heading).toBeFocused();
  expect(
    await page.evaluate(
      () =>
        document.documentElement.scrollWidth <=
        document.documentElement.clientWidth + 1,
    ),
  ).toBe(true);
  await page.evaluate(() =>
    document.documentElement.style.removeProperty("zoom"),
  );
  await page.locator(".panel-choice select").selectOption("classic");
  expect(await heading.evaluate((el) => getComputedStyle(el).font)).toBe(
    original,
  );
  await expect(shell).not.toHaveCSS("background-color", "rgb(14, 19, 27)");
}
