import { DEFAULT_THEME, type ColorTheme } from "./theme";

export const APPEARANCE_STORAGE_KEY = "surfacewatch_appearance";
export const LEGACY_SIDEBAR_KEY = "surfacewatch_sidebar_collapsed";

export const fontSizeOptions = [
  { value: "small", label: "Small", description: "14 px", scale: 0.875 },
  { value: "default", label: "Default", description: "18 px", scale: 1.125 },
  { value: "large", label: "Large", description: "20 px", scale: 1.25 },
  { value: "extra-large", label: "Extra large", description: "22 px", scale: 1.375 }
] as const;

export const densityOptions = [
  { value: "compact", label: "Compact", description: "More information per screen" },
  { value: "comfortable", label: "Comfortable", description: "Default spacing" },
  { value: "spacious", label: "Spacious", description: "More space between elements" }
] as const;

export const motionOptions = [
  { value: "system", label: "System", description: "Follow device motion preferences" },
  { value: "full", label: "Full", description: "All animations and transitions" },
  { value: "reduced", label: "Reduced", description: "Short color transitions, minimal movement" },
  { value: "off", label: "Off", description: "Instant interface changes" }
] as const;

export const fontFamilyOptions = [
  { value: "system", label: "System", description: "Native interface", family: '"Segoe UI Variable", Inter, "Segoe UI", system-ui, sans-serif' },
  { value: "arial", label: "Arial", description: "Classic sans serif", family: "Arial, Helvetica, sans-serif" },
  { value: "verdana", label: "Verdana", description: "Wide, readable letters", family: "Verdana, Geneva, sans-serif" },
  { value: "trebuchet", label: "Trebuchet", description: "Humanist sans serif", family: '"Trebuchet MS", Arial, sans-serif' },
  { value: "georgia", label: "Georgia", description: "Editorial serif", family: 'Georgia, "Times New Roman", serif' },
  { value: "mono", label: "Monospace", description: "Technical console", family: '"Cascadia Code", Consolas, monospace' }
] as const;

export const radiusOptions = [
  { value: "sharp", label: "Sharp", description: "Square corners" },
  { value: "subtle", label: "Subtle", description: "6 px card corners" },
  { value: "default", label: "Default", description: "12 px card corners" },
  { value: "rounded", label: "Rounded", description: "20 px card corners" }
] as const;

export const sidebarPositionOptions = [
  { value: "left", label: "Left", description: "Navigation on the left" },
  { value: "right", label: "Right", description: "Navigation on the right" }
] as const;

export const sidebarWidthOptions = [
  { value: "narrow", label: "Narrow", description: "224 px" },
  { value: "default", label: "Standard", description: "248 px" },
  { value: "wide", label: "Wide", description: "304 px" }
] as const;

export const sidebarModeOptions = [
  { value: "expanded", label: "Expanded", description: "Icons and navigation labels" },
  { value: "icons", label: "Icons only", description: "Compact navigation rail" }
] as const;

export type AppearancePreferences = {
  fontSize: typeof fontSizeOptions[number]["value"];
  density: typeof densityOptions[number]["value"];
  motion: typeof motionOptions[number]["value"];
  accent: string | null;
  fontFamily: typeof fontFamilyOptions[number]["value"];
  radius: typeof radiusOptions[number]["value"];
  background: string | null;
  card: string | null;
  sidebarColor: string | null;
  sidebarPosition: typeof sidebarPositionOptions[number]["value"];
  sidebarWidth: typeof sidebarWidthOptions[number]["value"];
  sidebarMode: typeof sidebarModeOptions[number]["value"];
};

export const defaultAppearance: AppearancePreferences = {
  fontSize: "default",
  density: "comfortable",
  motion: "system",
  accent: null,
  fontFamily: "system",
  radius: "default",
  background: null,
  card: null,
  sidebarColor: null,
  sidebarPosition: "left",
  sidebarWidth: "default",
  sidebarMode: "expanded"
};

export function normalizeAccent(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const hex = value.trim().replace(/^#/, "").toUpperCase();
  if (/^[0-9A-F]{3}$/.test(hex)) return `#${hex.split("").map((character) => character.repeat(2)).join("")}`;
  return /^[0-9A-F]{6}$/.test(hex) ? `#${hex}` : null;
}

const appearanceOptionValues = {
  fontSize: fontSizeOptions.map((option) => option.value),
  density: densityOptions.map((option) => option.value),
  motion: motionOptions.map((option) => option.value),
  fontFamily: fontFamilyOptions.map((option) => option.value),
  radius: radiusOptions.map((option) => option.value),
  sidebarPosition: sidebarPositionOptions.map((option) => option.value),
  sidebarWidth: sidebarWidthOptions.map((option) => option.value),
  sidebarMode: sidebarModeOptions.map((option) => option.value)
};

// Passed into the first-paint script as well as used during hydration.
function readAppearance(raw: string | null, legacyCollapsed: boolean, defaults: AppearancePreferences, allowed: Record<string, readonly string[]>, normalize: (color: unknown) => string | null): AppearancePreferences {
  const result: Record<string, unknown> = { ...defaults, sidebarMode: legacyCollapsed ? "icons" : "expanded" };
  try {
    const stored = JSON.parse(raw ?? "{}");
    for (const [property, values] of Object.entries(allowed)) {
      if (values.includes(stored?.[property])) result[property] = stored[property];
    }
    for (const property of ["accent", "background", "card", "sidebarColor"]) {
      result[property] = normalize(stored?.[property]);
    }
  } catch {
    // Keep the defaults and the previous sidebar preference for invalid stored data.
  }
  return result as AppearancePreferences;
}

export function parseAppearance(raw: string | null, legacyCollapsed = false): AppearancePreferences {
  return readAppearance(raw, legacyCollapsed, defaultAppearance, appearanceOptionValues, normalizeAccent);
}

export function resolveMotion(motion: AppearancePreferences["motion"], prefersReducedMotion: boolean) {
  return motion === "system" ? (prefersReducedMotion ? "reduced" : "full") : motion;
}

const themeSurfaces = {
  dark: { background: "#090F19", card: "#0D1522", elevated: "#131E2E", foreground: "#EFF5FC", muted: "#7C91A9", accentText: "#7DE7DD", light: false },
  light: { background: "#F0F5F8", card: "#FFFFFF", elevated: "#F9FBFD", foreground: "#142634", muted: "#5B6F7E", accentText: "#007167", light: true },
  midnight: { background: "#080D1B", card: "#10182A", elevated: "#16213B", foreground: "#F1F5FF", muted: "#8397BB", accentText: "#A9BDFF", light: false },
  amethyst: { background: "#150F21", card: "#1F172F", elevated: "#292035", foreground: "#F6F0FF", muted: "#A295B5", accentText: "#D7BBFF", light: false },
  forest: { background: "#0A1713", card: "#11221B", elevated: "#192C23", foreground: "#EBF7EF", muted: "#859F91", accentText: "#9AE7D1", light: false },
  graphite: { background: "#131416", card: "#1D1F22", elevated: "#25282C", foreground: "#F3F4F6", muted: "#8E98A5", accentText: "#DEE3EA", light: false },
  copper: { background: "#1A1412", card: "#241C18", elevated: "#2E241E", foreground: "#F9F0E8", muted: "#A99283", accentText: "#F2C7A4", light: false },
  daybreak: { background: "#EDF2FF", card: "#FFFFFF", elevated: "#F8FAFF", foreground: "#17284C", muted: "#53678A", accentText: "#24499B", light: true },
  parchment: { background: "#F5EFE6", card: "#FFFCF7", elevated: "#FCF8F1", foreground: "#36271C", muted: "#786552", accentText: "#804B27", light: true }
} satisfies Record<ColorTheme, { background: string; card: string; elevated: string; foreground: string; muted: string; accentText: string; light: boolean }>;

type CustomColors = Pick<AppearancePreferences, "accent" | "background" | "card" | "sidebarColor">;
type SurfaceTheme = typeof themeSurfaces[ColorTheme];

export function getThemeSurfaces(theme: ColorTheme) {
  return themeSurfaces[theme];
}

// Shared with the first-paint script. Keep the palette calculation self-contained.
function calculatePalette(colors: CustomColors, base: SurfaceTheme) {
  function rgb(hex: string) {
    return [1, 3, 5].map((index) => parseInt(hex.slice(index, index + 2), 16));
  }

  function hex(color: number[]) {
    return `#${color.map((channel) => channel.toString(16).padStart(2, "0")).join("").toUpperCase()}`;
  }

  function mix(from: number[], to: number[], weight: number) {
    return from.map((channel, index) => Math.round(channel * (1 - weight) + to[index] * weight));
  }

  function luminance(color: number[]) {
    const channels = color.map((channel) => channel / 255).map((value) => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  }

  function contrast(first: number[], second: number[]) {
    const a = luminance(first);
    const b = luminance(second);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  }

  // Surface overrides retain the selected theme's light or dark contrast.
  const surfaceTarget = base.light ? [255, 255, 255] : [0, 0, 0];
  const foreground = rgb(base.foreground);
  const readableText = [rgb(base.muted), rgb(base.accentText)];
  function readableSurface(selected: number[]) {
    for (let step = 0; step <= 100; step++) {
      const candidate = mix(selected, surfaceTarget, step / 100);
      if (readableText.every((text) => contrast(candidate, text) >= 4.5)) return candidate;
    }
    return surfaceTarget;
  }

  const background = colors.background ? readableSurface(rgb(colors.background)) : rgb(base.background);
  const card = colors.card ? readableSurface(rgb(colors.card)) : rgb(base.card);
  const elevated = colors.card ? readableSurface(mix(card, foreground, 0.06)) : rgb(base.elevated);
  const sidebar = colors.sidebarColor ? readableSurface(rgb(colors.sidebarColor)) : card;
  const tokens: Record<string, string> = {};
  let appliedAccent: string | null = null;

  if (colors.background) tokens["--surface-950"] = background.join(" ");
  if (colors.card) {
    tokens["--surface-900"] = card.join(" ");
    tokens["--surface-850"] = elevated.join(" ");
    tokens["--surface-800"] = readableSurface(mix(card, foreground, 0.12)).join(" ");
    tokens["--surface-700"] = mix(card, foreground, 0.22).join(" ");
    tokens["--chart-grid"] = hex(mix(card, foreground, 0.16));
  }
  if (colors.sidebarColor) tokens["--sidebar-surface"] = sidebar.join(" ");

  if (colors.accent) {
    const selected = rgb(colors.accent);
    const target = base.light ? [0, 0, 0] : [255, 255, 255];
    const ink = base.light ? [255, 255, 255] : [0, 0, 0];
    const surfaces = [background, card, elevated, sidebar];
    let primary = selected;
    for (let step = 0; step <= 100; step++) {
      primary = mix(selected, target, step / 100);
      if (surfaces.every((surface) => contrast(primary, surface) >= 4.9) && contrast(primary, ink) >= 4.5) break;
    }
    tokens["--cyan-50"] = mix(primary, target, 0.55).join(" ");
    tokens["--cyan-100"] = mix(primary, target, 0.35).join(" ");
    tokens["--cyan-200"] = mix(primary, target, 0.17).join(" ");
    tokens["--cyan-300"] = primary.join(" ");
    tokens["--cyan-950"] = mix(primary, elevated, 0.68).join(" ");
    tokens["--slate-950"] = ink.join(" ");
    appliedAccent = hex(primary);
  }

  return { tokens, background: hex(background), card: hex(card), sidebar: hex(sidebar), accent: appliedAccent };
}

export function buildAppearancePalette(colors: CustomColors, theme: ColorTheme) {
  return calculatePalette(colors, themeSurfaces[theme]);
}

export function buildAccentPalette(accent: string, theme: ColorTheme) {
  return buildAppearancePalette({ accent, background: null, card: null, sidebarColor: null }, theme).tokens;
}

const paletteProperties = [
  "--cyan-50", "--cyan-100", "--cyan-200", "--cyan-300", "--cyan-950", "--slate-950",
  "--surface-950", "--surface-900", "--surface-850", "--surface-800", "--surface-700", "--chart-grid", "--sidebar-surface"
];

function appearanceAttributes(appearance: AppearancePreferences, prefersReducedMotion: boolean) {
  return {
    fontSize: appearance.fontSize,
    density: appearance.density,
    motion: appearance.motion === "system" ? (prefersReducedMotion ? "reduced" : "full") : appearance.motion,
    fontFamily: appearance.fontFamily,
    radius: appearance.radius,
    sidebarPosition: appearance.sidebarPosition,
    sidebarWidth: appearance.sidebarWidth,
    sidebarMode: appearance.sidebarMode
  };
}

export function applyAppearance(appearance: AppearancePreferences, theme: ColorTheme, prefersReducedMotion: boolean) {
  const root = document.documentElement;
  Object.assign(root.dataset, appearanceAttributes(appearance, prefersReducedMotion));
  const font = fontFamilyOptions.find((option) => option.value === appearance.fontFamily);
  if (font && appearance.fontFamily !== "system") root.style.setProperty("--interface-font", font.family);
  else root.style.removeProperty("--interface-font");
  const { tokens } = buildAppearancePalette(appearance, theme);

  for (const property of paletteProperties) {
    if (tokens[property]) root.style.setProperty(property, tokens[property]);
    else root.style.removeProperty(property);
  }
}

// The appearance script follows the theme script in the document head.
export const appearanceInitScript = `(() => {
  try {
    const root = document.documentElement;
    const appearance = (${readAppearance.toString()})(localStorage.getItem(${JSON.stringify(APPEARANCE_STORAGE_KEY)}), localStorage.getItem(${JSON.stringify(LEGACY_SIDEBAR_KEY)}) === "true", ${JSON.stringify(defaultAppearance)}, ${JSON.stringify(appearanceOptionValues)}, (${normalizeAccent.toString()}));
    Object.assign(root.dataset, (${appearanceAttributes.toString()})(appearance, matchMedia("(prefers-reduced-motion: reduce)").matches));
    const font = ${JSON.stringify(fontFamilyOptions)}.find(option => option.value === appearance.fontFamily);
    if (font && appearance.fontFamily !== "system") root.style.setProperty("--interface-font", font.family);
    const themes = ${JSON.stringify(themeSurfaces)};
    const palette = (${calculatePalette.toString()})(appearance, themes[root.dataset.theme] || themes[${JSON.stringify(DEFAULT_THEME)}]);
    for (const [property, value] of Object.entries(palette.tokens)) root.style.setProperty(property, value);
  } catch {}
})();`;
