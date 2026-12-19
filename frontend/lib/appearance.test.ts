import { describe, expect, it } from "vitest";
import { appearanceInitScript, buildAccentPalette, buildAppearancePalette, defaultAppearance, getThemeSurfaces, normalizeAccent, parseAppearance, resolveMotion } from "./appearance";
import { themeOptions, type ColorTheme } from "./theme";

function appearanceOnFirstPaint(saved: string | null, theme: ColorTheme, reduced: boolean) {
  const styles: Record<string, string> = {};
  const document = { documentElement: { dataset: { theme }, style: { setProperty: (property: string, value: string) => { styles[property] = value; } } } };
  new Function("localStorage", "document", "matchMedia", appearanceInitScript)({ getItem: (key: string) => key === "surfacewatch_appearance" ? saved : null }, document, () => ({ matches: reduced }));
  return { attributes: document.documentElement.dataset, styles };
}

function contrast(first: string, second: string) {
  const luminance = (color: string) => {
    const channels = color.split(" ").map(Number).map((channel) => channel / 255).map((value) => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const a = luminance(first);
  const b = luminance(second);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

describe("appearance preferences", () => {
  it("restores defaults for missing or invalid data", () => {
    expect(parseAppearance(null)).toEqual(defaultAppearance);
    expect(parseAppearance("bad JSON")).toEqual(defaultAppearance);
    expect(parseAppearance(JSON.stringify({ fontSize: "unknown", density: false, motion: 2, accent: "red" }))).toEqual(defaultAppearance);
  });

  it("normalizes hex colors and rejects arbitrary CSS", () => {
    expect(normalizeAccent("#abc")).toBe("#AABBCC");
    expect(normalizeAccent("50ddcd")).toBe("#50DDCD");
    expect(normalizeAccent("#00ff00; color:red")).toBeNull();
    expect(normalizeAccent("#12345")).toBeNull();
  });

  it("applies saved appearance and custom accent before the first paint", () => {
    const saved = { fontSize: "extra-large", density: "compact", motion: "off", accent: "#C54CF5" };
    expect(parseAppearance(JSON.stringify(saved))).toEqual({ ...defaultAppearance, ...saved });
    const firstPaint = appearanceOnFirstPaint(JSON.stringify(saved), "amethyst", false);
    expect(firstPaint.attributes).toMatchObject({ theme: "amethyst", fontSize: "extra-large", density: "compact", motion: "off" });
    expect(firstPaint.styles).toEqual(buildAccentPalette(saved.accent, "amethyst"));
  });

  it("follows reduced motion by default and honors explicit selections", () => {
    expect(resolveMotion("system", true)).toBe("reduced");
    expect(resolveMotion("system", false)).toBe("full");
    expect(resolveMotion("full", true)).toBe("full");
    expect(appearanceOnFirstPaint(null, "dark", true).attributes).toMatchObject({ theme: "dark", fontSize: "default", density: "comfortable", motion: "reduced" });
  });

  it("keeps custom accents readable on primary controls across every theme", () => {
    for (const theme of themeOptions) {
      if (theme.value === "system") continue;
      for (const color of ["#FFFFFF", "#000000", "#0000FF", "#FF0000", "#777777", "#50DDCD"]) {
        const palette = buildAccentPalette(color, theme.value);
        expect(contrast(palette["--cyan-300"], palette["--slate-950"])).toBeGreaterThanOrEqual(4.5);
        expect(contrast(palette["--cyan-200"], palette["--slate-950"])).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("migrates the previous collapsed sidebar preference while honoring a new explicit layout", () => {
    expect(parseAppearance(null, true).sidebarMode).toBe("icons");
    expect(parseAppearance(JSON.stringify({ sidebarMode: "expanded" }), true).sidebarMode).toBe("expanded");
    expect(parseAppearance(JSON.stringify({ fontSize: "large" }), true)).toEqual({ ...defaultAppearance, fontSize: "large", sidebarMode: "icons" });
  });

  it("restores the added customization settings before the first paint", () => {
    const saved = { ...defaultAppearance, fontFamily: "georgia", radius: "sharp", background: "#345678", card: "#123456", sidebarColor: "#432156", sidebarPosition: "right", sidebarWidth: "wide", sidebarMode: "icons" } as const;
    expect(parseAppearance(JSON.stringify(saved))).toEqual(saved);
    const paint = appearanceOnFirstPaint(JSON.stringify(saved), "dark", false);
    expect(paint.attributes).toMatchObject({ fontFamily: "georgia", radius: "sharp", sidebarPosition: "right", sidebarWidth: "wide", sidebarMode: "icons" });
    expect(paint.styles).toEqual({ "--interface-font": 'Georgia, "Times New Roman", serif', ...buildAppearancePalette(saved, "dark").tokens });
  });

  it("keeps custom surfaces and accent readable and supports distinct sidebar colors", () => {
    const hexToRgb = (color: string) => [1, 3, 5].map((index) => parseInt(color.slice(index, index + 2), 16)).join(" ");
    for (const theme of themeOptions) {
      if (theme.value === "system") continue;
      const colors = { ...defaultAppearance, background: "#FFFFFF", card: "#000000", sidebarColor: "#D08020", accent: "#6020BB" };
      const palette = buildAppearancePalette(colors, theme.value);
      const base = getThemeSurfaces(theme.value);
      for (const surface of [palette.background, palette.card, palette.sidebar]) {
        expect(contrast(hexToRgb(surface), hexToRgb(base.muted))).toBeGreaterThanOrEqual(4.5);
        expect(contrast(hexToRgb(surface), palette.tokens["--cyan-300"])).toBeGreaterThanOrEqual(4.5);
      }
      expect(contrast(palette.tokens["--cyan-300"], palette.tokens["--slate-950"])).toBeGreaterThanOrEqual(4.5);
      expect(palette.tokens["--sidebar-surface"]).toBe(hexToRgb(palette.sidebar));
    }
  });
});
