import { expect, test } from "@playwright/test";

const WIDTHS = [360, 820, 1440];
const VIEWPORT_HEIGHT = 900;
const LAYOUT_TOLERANCE_PX = 1;
const PETROL = "rgb(5, 37, 46)";
const BONE = "rgb(249, 248, 246)";
const COLORS = {
  light: {
    background: PETROL,
    foreground: BONE,
    hover: "rgb(8, 51, 63)",
    selection: "rgb(255, 255, 255)",
  },
  dark: {
    background: BONE,
    foreground: PETROL,
    hover: "rgb(240, 244, 244)",
    selection: BONE,
  },
};

for (const theme of ["light", "dark"] as const) {
  for (const width of WIDTHS) {
    test(`tabs fit ${width}px in ${theme} mode`, async ({ page }) => {
      await page.setViewportSize({ width, height: VIEWPORT_HEIGHT });
      await page.goto("/app/tests/browser/tabs.html");
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
      }, theme);
      await page.evaluate(async () => {
        await document.fonts.ready;
      });
      const action = page.getByRole("button", { name: "Expand bunker label" });
      await expect(action).toHaveCSS(
        "background-color",
        COLORS[theme].background,
      );
      await expect(action).toHaveCSS("color", COLORS[theme].foreground);
      await action.hover();
      await expect(action).toHaveCSS("background-color", COLORS[theme].hover);
      const track = page.getByRole("radiogroup", { name: "Usage type" });
      await track.getByRole("radio", { name: "API", exact: true }).focus();
      await page.keyboard.press("ArrowRight");
      await expect(
        track.getByRole("radio", { name: "Containers", exact: true }),
      ).toBeFocused();
      await expect(page.getByRole("status")).toHaveText("containers");
      await page.keyboard.press("ArrowRight");
      await page.getByRole("button", { name: "Expand bunker label" }).click();
      await expect(
        track.getByRole("radio", {
          name: "Bunkers and persistent workspaces",
        }),
      ).toBeChecked();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - innerWidth,
      );
      expect(overflow).toBeLessThanOrEqual(LAYOUT_TOLERANCE_PX);
      const selected = track.locator("label:has(:checked)");
      await expect(selected).toHaveCSS(
        "background-color",
        COLORS[theme].selection,
      );
      await expect(selected).toHaveCSS("color", "rgb(5, 37, 46)");
      await page.screenshot({
        path: `test-results/tabs-${width}-${theme}.png`,
      });
      await page.getByRole("button", { name: "Clear selection" }).click();
      await expect(track.locator(":checked")).toHaveCount(0);
    });
  }
}

test("reduced motion updates selection without animation", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/app/tests/browser/tabs.html");
  const track = page.getByRole("radiogroup", { name: "Usage type" });
  await track.getByText("Containers", { exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("containers");
  await expect(track.locator("label:has(:checked)")).toHaveCSS(
    "transition-duration",
    "0s",
  );
});
