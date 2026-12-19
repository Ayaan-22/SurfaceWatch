"use client";

import { Check, Monitor, Palette } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { DEFAULT_THEME, parseTheme, resolveTheme, THEME_STORAGE_KEY, themeOptions, type ColorTheme, type ThemePreference } from "@/lib/theme";
import { APPEARANCE_STORAGE_KEY, LEGACY_SIDEBAR_KEY, applyAppearance, defaultAppearance, parseAppearance, type AppearancePreferences } from "@/lib/appearance";
import { cn } from "@/lib/utils";

type ThemeContextValue = {
  theme: ThemePreference;
  prefersDark: boolean;
  prefersReducedMotion: boolean;
  appearance: AppearancePreferences;
  changeTheme: (theme: ThemePreference) => void;
  changeAppearance: (changes: Partial<AppearancePreferences>) => void;
};

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function useAppearance() {
  const context = useContext(ThemeContext);
  if (!context) throw new Error("Appearance controls require ThemeProvider.");
  return context;
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<ThemePreference>(DEFAULT_THEME);
  const [prefersDark, setPrefersDark] = useState(true);
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(false);
  const [appearance, setAppearance] = useState<AppearancePreferences>(defaultAppearance);
  const currentTheme = useRef<ThemePreference>(DEFAULT_THEME);
  const currentAppearance = useRef<AppearancePreferences>(defaultAppearance);

  const applyPreferences = useCallback((preference: ThemePreference, nextAppearance: AppearancePreferences, dark: boolean, reducedMotion: boolean) => {
    currentTheme.current = preference;
    currentAppearance.current = nextAppearance;
    const resolvedTheme = resolveTheme(preference, dark);
    document.documentElement.dataset.theme = resolvedTheme;
    applyAppearance(nextAppearance, resolvedTheme, reducedMotion);
    setTheme(preference);
    setPrefersDark(dark);
    setPrefersReducedMotion(reducedMotion);
    setAppearance(nextAppearance);
  }, []);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const motionMedia = window.matchMedia("(prefers-reduced-motion: reduce)");

    function syncStorage() {
      try {
        applyPreferences(parseTheme(localStorage.getItem(THEME_STORAGE_KEY)), parseAppearance(localStorage.getItem(APPEARANCE_STORAGE_KEY), localStorage.getItem(LEGACY_SIDEBAR_KEY) === "true"), media.matches, motionMedia.matches);
      } catch {
        applyPreferences(currentTheme.current, currentAppearance.current, media.matches, motionMedia.matches);
      }
    }

    function syncSystem() {
      applyPreferences(currentTheme.current, currentAppearance.current, media.matches, motionMedia.matches);
    }

    function onStorage(event: StorageEvent) {
      if ([THEME_STORAGE_KEY, APPEARANCE_STORAGE_KEY, LEGACY_SIDEBAR_KEY, null].includes(event.key)) syncStorage();
    }

    syncStorage();
    media.addEventListener("change", syncSystem);
    motionMedia.addEventListener("change", syncSystem);
    window.addEventListener("storage", onStorage);
    return () => {
      media.removeEventListener("change", syncSystem);
      motionMedia.removeEventListener("change", syncSystem);
      window.removeEventListener("storage", onStorage);
    };
  }, [applyPreferences]);

  function changeTheme(preference: ThemePreference) {
    applyPreferences(preference, currentAppearance.current, window.matchMedia("(prefers-color-scheme: dark)").matches, window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, preference);
    } catch {
      // The selected appearance still works for the current session.
    }
  }

  function changeAppearance(changes: Partial<AppearancePreferences>) {
    const next = { ...currentAppearance.current, ...changes };
    applyPreferences(currentTheme.current, next, window.matchMedia("(prefers-color-scheme: dark)").matches, window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    try {
      localStorage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Preferences remain available for the current session.
    }
  }

  return (
    <ThemeContext.Provider value={{ theme, prefersDark, prefersReducedMotion, appearance, changeTheme, changeAppearance }}>
      {children}
    </ThemeContext.Provider>
  );
}

function ThemePreview({ theme }: { theme: ColorTheme }) {
  return (
    <div data-theme={theme} aria-hidden="true" className="flex h-[72px] w-full min-w-0 overflow-hidden rounded-lg border border-white/10 bg-surface-950 sm:h-[84px]">
      <div className="flex w-1/4 max-w-[46px] shrink-0 flex-col gap-2 border-r border-white/10 bg-surface-900 p-2">
        <span className="h-3 w-3 rounded bg-cyan-300" />
        <span className="h-1.5 w-full rounded-sm bg-cyan-300/30" />
        <span className="h-1 w-4/5 rounded-full bg-surface-700" />
        <span className="h-1 w-3/4 rounded-full bg-surface-700" />
      </div>
      <div className="flex min-w-0 flex-1 flex-col gap-2 p-2">
        <div className="flex items-center justify-between gap-2">
          <span className="h-1.5 w-2/5 rounded-full bg-slate-300" />
          <span className="h-3 w-1/4 rounded-sm bg-cyan-300" />
        </div>
        <div className="grid flex-1 grid-cols-2 gap-1.5">
          <div className="flex min-w-0 flex-col justify-between rounded border border-white/10 bg-surface-900 p-1.5">
            <span className="h-1 w-3/4 rounded-full bg-slate-500" />
            <span className="h-2 w-2/5 rounded-sm bg-white" />
            <span className="h-1 w-full rounded-full bg-surface-700"><span className="block h-full w-3/5 rounded-full bg-cyan-300" /></span>
          </div>
          <div className="flex items-end gap-1 rounded border border-white/10 bg-surface-900 p-1.5">
            {[50, 70, 40, 90].map((height) => (
              <span key={height} className="w-full rounded-sm bg-cyan-300/65" style={{ height: `${height}%` }} />
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export function ThemeControl({ compact = false }: { compact?: boolean }) {
  const groupName = useId();
  const { theme, prefersDark, appearance, changeTheme } = useAppearance();
  const current = themeOptions.find((option) => option.value === theme) ?? themeOptions[0];

  if (compact) {
    return (
      <label title={`Color theme: ${current.label}`} className="relative grid h-10 w-10 shrink-0 cursor-pointer place-items-center rounded-lg border border-white/10 text-slate-300 hover:border-cyan-300/40 hover:text-cyan-200 focus-within:ring-2 focus-within:ring-cyan-300">
        <Palette size={18} aria-hidden="true" />
        <select aria-label="Color theme" value={theme} onChange={(event) => changeTheme(parseTheme(event.target.value))} className="absolute inset-0 h-full w-full cursor-pointer opacity-0">
          {themeOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
        </select>
      </label>
    );
  }

  return (
    <fieldset className="space-y-6">
      <legend className="sr-only">Color theme</legend>
      {(["dark", "light", "system"] as const).map((mode) => (
        <div key={mode}>
          <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">{mode === "system" ? "Automatic" : `${mode} themes`}</h3>
          <div className={cn("grid gap-3", mode === "system" ? "grid-cols-1" : appearance.fontSize === "extra-large" ? "sm:grid-cols-2 xl:grid-cols-3" : "min-[380px]:grid-cols-2 xl:grid-cols-3")}>
            {themeOptions.filter((option) => option.mode === mode).map((option) => (
              <label key={option.value} className={cn("group relative flex cursor-pointer flex-col gap-3 rounded-xl border p-3 transition focus-within:ring-2 focus-within:ring-cyan-300", theme === option.value ? "border-cyan-300 bg-cyan-300/5" : "border-white/10 bg-surface-850 hover:border-cyan-300/40", mode === "system" && "sm:max-w-[340px]")}>
                <input type="radio" name={groupName} value={option.value} checked={theme === option.value} onChange={() => changeTheme(option.value)} className="sr-only" />
                {option.value === "system" ? (
                  <div className="grid grid-cols-2 gap-1.5"><ThemePreview theme="dark" /><ThemePreview theme="light" /></div>
                ) : <ThemePreview theme={option.value} />}
                <div className="flex min-w-0 items-start justify-between gap-2 px-1 pb-1">
                  <span className="min-w-0">
                    <span className="flex items-center gap-1.5 font-semibold text-white">{option.value === "system" && <Monitor size={15} />}{option.label}</span>
                    <span className="mt-1 block text-xs leading-5 text-slate-400">{option.description}{option.value === "system" && ` · Currently ${prefersDark ? "dark" : "light"}`}</span>
                  </span>
                  <span className={cn("grid h-5 w-5 shrink-0 place-items-center rounded-full border", theme === option.value ? "border-cyan-300 bg-cyan-300 text-slate-950" : "border-white/20 text-transparent")}>
                    <Check size={13} strokeWidth={3} aria-hidden="true" />
                  </span>
                </div>
              </label>
            ))}
          </div>
        </div>
      ))}
    </fieldset>
  );
}
