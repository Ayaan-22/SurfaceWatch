import { describe, expect, it } from "vitest";
import { parseTheme, resolveTheme, themeInitScript, themeOptions } from "./theme";

function themeOnFirstPaint(saved: string | null, prefersDark: boolean) {
  const document = { documentElement: { dataset: { theme: "" } } };
  const storage = { getItem: () => saved };
  const matchMedia = () => ({ matches: prefersDark });
  new Function("localStorage", "document", "matchMedia", themeInitScript)(storage, document, matchMedia);
  return document.documentElement.dataset.theme;
}

describe("theme preferences", () => {
  it.each(themeOptions)("restores $label before the first paint", ({ value }) => {
    expect(parseTheme(value)).toBe(value);
    expect(themeOnFirstPaint(value, true)).toBe(resolveTheme(value, true));
    expect(themeOnFirstPaint(value, false)).toBe(resolveTheme(value, false));
  });

  it.each([null, "unknown"])("falls back to Daybreak for %s", (value) => {
    expect(parseTheme(value)).toBe("daybreak");
    expect(themeOnFirstPaint(value, false)).toBe("daybreak");
    expect(themeOnFirstPaint(value, true)).toBe("daybreak");
  });
});
