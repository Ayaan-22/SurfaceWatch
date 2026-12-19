export const THEME_STORAGE_KEY = "surfacewatch_theme";

export const themeOptions = [
  { value: "dark", label: "Dark", description: "Deep navy and teal", mode: "dark", accent: "#50DDCD" },
  { value: "light", label: "Light", description: "Cool white and teal", mode: "light", accent: "#0F7E72" },
  { value: "midnight", label: "Midnight", description: "Ink navy and electric blue", mode: "dark", accent: "#85A6FF" },
  { value: "amethyst", label: "Amethyst", description: "Deep plum and lavender", mode: "dark", accent: "#C5A3FF" },
  { value: "forest", label: "Forest", description: "Pine green and mint", mode: "dark", accent: "#84DBC3" },
  { value: "graphite", label: "Graphite", description: "Charcoal and silver", mode: "dark", accent: "#D1D7E0" },
  { value: "copper", label: "Copper", description: "Warm espresso and copper", mode: "dark", accent: "#E9B58E" },
  { value: "daybreak", label: "Daybreak", description: "Cloud white and cobalt · Default theme", mode: "light", accent: "#2855B2" },
  { value: "parchment", label: "Parchment", description: "Warm cream and bronze", mode: "light", accent: "#93592E" },
  { value: "system", label: "System", description: "Follow device appearance", mode: "system" }
] as const;

export type ThemePreference = typeof themeOptions[number]["value"];
export type ColorTheme = Exclude<ThemePreference, "system">;
export const DEFAULT_THEME = "daybreak" satisfies ColorTheme;

const themeValues = themeOptions.map((option) => option.value);

export function parseTheme(value: string | null): ThemePreference {
  return themeOptions.find((option) => option.value === value)?.value ?? DEFAULT_THEME;
}

export function resolveTheme(preference: ThemePreference, prefersDark: boolean): ColorTheme {
  return preference === "system" ? (prefersDark ? "dark" : "light") : preference;
}

// Run before the first paint so saved colors apply on every route, including reloads.
export const themeInitScript = `(() => {
  try {
    const saved = localStorage.getItem(${JSON.stringify(THEME_STORAGE_KEY)});
    const theme = ${JSON.stringify(themeValues)}.includes(saved) ? saved : ${JSON.stringify(DEFAULT_THEME)};
    document.documentElement.dataset.theme = theme === "system"
      ? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")
      : theme;
  } catch { document.documentElement.dataset.theme = ${JSON.stringify(DEFAULT_THEME)}; }
})();`;
