"use client";

import { Monitor, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

const key = "surfacewatch_theme";
const themeOptions = [
  { value: "dark", label: "Dark", icon: Moon },
  { value: "light", label: "Light", icon: Sun },
  { value: "system", label: "System", icon: Monitor }
] as const;
type Theme = typeof themeOptions[number]["value"];

function readTheme(): Theme {
  const value = localStorage.getItem(key);
  return value === "light" || value === "system" ? value : "dark";
}

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme === "system"
    ? (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")
    : theme;
}

export function ThemeControl({ compact = false }: { compact?: boolean }) {
  const [theme, setTheme] = useState<Theme>("dark");

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    function sync() {
      const current = readTheme();
      setTheme(current);
      applyTheme(current);
    }
    sync();
    media.addEventListener("change", sync);
    window.addEventListener("storage", sync);
    window.addEventListener("surfacewatch:theme", sync);
    return () => {
      media.removeEventListener("change", sync);
      window.removeEventListener("storage", sync);
      window.removeEventListener("surfacewatch:theme", sync);
    };
  }, []);

  function change(next: Theme) {
    localStorage.setItem(key, next);
    applyTheme(next);
    setTheme(next);
    window.dispatchEvent(new Event("surfacewatch:theme"));
  }

  const current = themeOptions.find((option) => option.value === theme) ?? themeOptions[0];
  if (compact) {
    const next = themeOptions[(themeOptions.indexOf(current) + 1) % themeOptions.length];
    return (
      <button type="button" onClick={() => change(next.value)} aria-label={`Theme: ${current.label}. Switch to ${next.label}`} title={`Theme: ${current.label}`} className="grid h-10 w-10 shrink-0 place-items-center rounded-lg border border-white/10 text-slate-300 hover:border-cyan-300/40 hover:text-cyan-200">
        <current.icon size={17} />
      </button>
    );
  }

  return (
    <div className="grid grid-cols-3 gap-3" role="group" aria-label="Appearance">
      {themeOptions.map((option) => (
        <button key={option.value} type="button" aria-pressed={theme === option.value} onClick={() => change(option.value)} className={cn("flex min-h-24 flex-col items-center justify-center gap-2 rounded-xl border px-2 py-4 text-sm font-medium", theme === option.value ? "border-cyan-300/50 bg-cyan-300/10 text-cyan-200" : "border-white/10 bg-surface-950 text-slate-300 hover:border-cyan-300/35")}>
          <option.icon size={22} />{option.label}
        </button>
      ))}
    </div>
  );
}
