"use client";

import { Check, RotateCcw } from "lucide-react";
import { useEffect, useId, useState, type ReactNode } from "react";
import { buildAppearancePalette, defaultAppearance, densityOptions, fontSizeOptions, fontFamilyOptions, motionOptions, normalizeAccent, getThemeSurfaces, radiusOptions, sidebarModeOptions, sidebarPositionOptions, sidebarWidthOptions } from "@/lib/appearance";
import { resolveTheme, themeOptions } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { useAppearance } from "./theme-control";

type PreferenceOption<T extends string> = {
  value: T;
  label: string;
  description: string;
};

function PreferenceGroup<T extends string>({
  label, value, options, onChange, className, systemStatus, preview
}: {
  label: string;
  value: T;
  options: readonly PreferenceOption<T>[];
  onChange: (value: T) => void;
  className?: string;
  systemStatus?: string;
  preview?: (value: T) => ReactNode;
}) {
  const name = useId();

  return (
    <fieldset className="min-w-0">
      <legend className="mb-3 text-sm font-semibold text-white">{label}</legend>
      <div className={cn("grid gap-2", className)}>
        {options.map((option) => (
          <label key={option.value} className={cn("flex min-w-0 cursor-pointer items-start justify-between gap-2 rounded-lg border p-3 transition focus-within:ring-2 focus-within:ring-cyan-300", value === option.value ? "border-cyan-300 bg-cyan-300/5" : "border-white/10 bg-surface-850 hover:border-cyan-300/40")}>
            <input className="sr-only" type="radio" name={name} value={option.value} checked={value === option.value} onChange={() => onChange(option.value)} />
            <span className="min-w-0">
              {preview?.(option.value)}
              <span className="block break-words text-sm font-semibold text-white">{option.label}</span>
              <span className="mt-1 block text-xs leading-relaxed text-slate-400">{option.description}</span>
              {option.value === "system" && systemStatus && <span className="mt-1 block text-xs text-cyan-200">{systemStatus}</span>}
            </span>
            <span className={cn("grid h-5 w-5 shrink-0 place-items-center rounded-full border", value === option.value ? "border-cyan-300 bg-cyan-300 text-slate-950" : "border-white/20 text-transparent")}><Check size={13} aria-hidden="true" /></span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

const accentPresets = [
  { name: "Teal", hex: "#50DDCD" },
  { name: "Blue", hex: "#4F8CFF" },
  { name: "Violet", hex: "#A78BFA" },
  { name: "Pink", hex: "#EC72B3" },
  { name: "Rose", hex: "#F05B78" },
  { name: "Orange", hex: "#F4A261" },
  { name: "Gold", hex: "#F2CA66" },
  { name: "Green", hex: "#3DCB91" },
  { name: "Slate", hex: "#9DAFC7" }
];

function ColorControl({
  kind, title, description, value, defaultColor, appliedColor, onChange, presets = [], resetLabel
}: {
  kind: string;
  title: string;
  description: string;
  value: string | null;
  defaultColor: string;
  appliedColor: string;
  onChange: (value: string | null) => void;
  presets?: readonly { name: string; hex: string }[];
  resetLabel: string;
}) {
  const color = value ?? defaultColor;
  const headingId = useId();
  const [draft, setDraft] = useState(color);
  const [invalid, setInvalid] = useState(false);

  useEffect(() => {
    setDraft(color);
    setInvalid(false);
  }, [color]);

  function applyHex(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const normalized = normalizeAccent(draft);
    if (!normalized) {
      setInvalid(true);
      return;
    }
    onChange(normalized);
    setDraft(normalized);
    setInvalid(false);
  }

  return (
    <section className="min-w-0 rounded-xl border border-white/10 bg-surface-950 p-4 sm:p-5" aria-labelledby={headingId}>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 id={headingId} className="text-sm font-semibold text-white">{title}</h3>
          <p className="mt-1 text-sm text-slate-400">{description}</p>
        </div>
        <button type="button" disabled={!value} onClick={() => onChange(null)} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-slate-300 hover:border-cyan-300/40 disabled:opacity-50">{resetLabel}</button>
      </div>
      {presets.length > 0 && (
        <div className="mb-4 flex flex-wrap gap-2.5" role="group" aria-label={`${title} presets`}>
          {presets.map(({ name, hex }) => (
            <button key={hex} type="button" aria-label={`${name} ${kind} ${hex}`} aria-pressed={value === hex} title={`${name} ${hex}`} onClick={() => onChange(hex)} className={cn("grid h-9 w-9 place-items-center rounded-lg border-2 p-1", value === hex ? "border-cyan-200" : "border-transparent hover:border-white/30")}>
              <span className="block h-full w-full rounded-md border border-black/10" style={{ backgroundColor: hex }} />
            </button>
          ))}
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-[auto_minmax(0,1fr)] sm:items-end">
        <label className="space-y-2 text-xs font-medium text-slate-400">
          <span className="block">Custom color</span>
          <input type="color" aria-label={`Custom ${kind} color`} value={color.toLowerCase()} onChange={(event) => onChange(normalizeAccent(event.target.value))} className="block h-11 w-16 cursor-pointer rounded-lg border border-white/15 bg-surface-900 p-1" />
        </label>
        <form onSubmit={applyHex} className="flex min-w-0 items-end gap-2">
          <label className="block min-w-0 flex-1 space-y-2 text-xs font-medium text-slate-400">
            <span className="block">Hex value</span>
            <input aria-label={`${kind.charAt(0).toUpperCase() + kind.slice(1)} hex value`} aria-invalid={invalid} value={draft} onChange={(event) => { setDraft(event.target.value); setInvalid(false); }} spellCheck={false} maxLength={7} className="h-11 w-full min-w-0 rounded-lg border border-white/15 bg-surface-900 px-3 font-mono text-sm uppercase text-white outline-none focus:border-cyan-300" />
          </label>
          <button type="submit" className="h-11 shrink-0 rounded-lg bg-cyan-300 px-4 text-sm font-semibold text-slate-950 hover:bg-cyan-200">Apply</button>
        </form>
      </div>
      <div className="mt-3 flex items-center gap-3 rounded-lg border border-white/10 bg-surface-900 p-2.5">
        <span className="h-9 w-9 shrink-0 rounded-lg border border-white/20" style={{ backgroundColor: appliedColor }} aria-hidden="true" />
        <div className="min-w-0"><p className="text-xs font-medium text-slate-400">Applied {kind}</p><p className="font-mono text-sm font-semibold text-white">{appliedColor}</p></div>
      </div>
      {invalid && <p role="alert" className="mt-3 text-sm text-red-200">Enter a valid hex color, such as #50DDCD.</p>}
      {value && appliedColor !== value && <p className="mt-3 text-xs text-slate-400">The {kind} tone has been adjusted for readable contrast in this theme.</p>}
    </section>
  );
}

export function AppearanceControls() {
  const { appearance, theme, prefersDark, prefersReducedMotion, changeAppearance } = useAppearance();
  const resolved = resolveTheme(theme, prefersDark);
  const defaults = getThemeSurfaces(resolved);
  const palette = buildAppearancePalette(appearance, resolved);
  const option = themeOptions.find((item) => item.value === resolved);
  const themeAccent = option && "accent" in option ? option.accent : "#50DDCD";

  return (
    <div className="space-y-7">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-base font-semibold text-white">Interface preferences</h3>
        <button type="button" onClick={() => changeAppearance(defaultAppearance)} className="flex items-center gap-2 rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-slate-300 hover:border-cyan-300/40 hover:text-cyan-200"><RotateCcw size={14} /> Reset customization</button>
      </div>
      <PreferenceGroup label="Font family" value={appearance.fontFamily} options={fontFamilyOptions} onChange={(fontFamily) => changeAppearance({ fontFamily })} className="grid-cols-2 xl:grid-cols-3" preview={(value) => <span className="mb-2 block text-2xl font-semibold text-cyan-200" style={{ fontFamily: fontFamilyOptions.find((font) => font.value === value)?.family }}>Aa</span>} />
      <div className="grid gap-5 xl:grid-cols-2">
        <PreferenceGroup label="Font size" value={appearance.fontSize} options={fontSizeOptions} onChange={(fontSize) => changeAppearance({ fontSize })} className="grid-cols-2" />
        <PreferenceGroup label="Layout density" value={appearance.density} options={densityOptions} onChange={(density) => changeAppearance({ density })} className="sm:grid-cols-3" />
      </div>
      <PreferenceGroup label="Border radius" value={appearance.radius} options={radiusOptions} onChange={(radius) => changeAppearance({ radius })} className="grid-cols-2 xl:grid-cols-4" preview={(value) => <span aria-hidden="true" className="mb-2 block h-8 w-12 border border-cyan-300/50 bg-cyan-300/10" style={{ borderRadius: { sharp: 0, subtle: 6, default: 12, rounded: 20 }[value] }} />} />
      <PreferenceGroup label="Animations" value={appearance.motion} options={motionOptions} onChange={(motion) => changeAppearance({ motion })} className="sm:grid-cols-2 xl:grid-cols-4" systemStatus={`Currently ${prefersReducedMotion ? "reduced" : "full"}`} />
      <div className="space-y-4 border-t border-white/10 pt-6">
        <h3 className="text-base font-semibold text-white">Workspace colors</h3>
        <ColorControl kind="accent" title="Accent color" description="Personalize buttons, highlights, charts, and active navigation." value={appearance.accent} defaultColor={themeAccent} appliedColor={palette.accent ?? themeAccent} onChange={(accent) => changeAppearance({ accent })} presets={accentPresets} resetLabel="Use theme accent" />
        <div className="grid gap-4 lg:grid-cols-2">
          <ColorControl kind="background" title="Background color" description="Change the base color of the workspace and page surfaces." value={appearance.background} defaultColor={defaults.background} appliedColor={palette.background} onChange={(background) => changeAppearance({ background })} resetLabel="Use theme background" />
          <ColorControl kind="card" title="Card color" description="Change panels, dialogs, and related elevated surfaces." value={appearance.card} defaultColor={defaults.card} appliedColor={palette.card} onChange={(card) => changeAppearance({ card })} resetLabel="Use theme card" />
        </div>
      </div>
      <div className="space-y-5 border-t border-white/10 pt-6">
        <div>
          <h3 className="text-base font-semibold text-white">Sidebar</h3>
          <p className="mt-1 text-sm text-slate-400">Customize desktop navigation. The mobile menu keeps its full labels.</p>
        </div>
        <div className="grid gap-5 xl:grid-cols-2">
          <PreferenceGroup label="Sidebar position" value={appearance.sidebarPosition} options={sidebarPositionOptions} onChange={(sidebarPosition) => changeAppearance({ sidebarPosition })} className="grid-cols-2" />
          <PreferenceGroup label="Sidebar layout" value={appearance.sidebarMode} options={sidebarModeOptions} onChange={(sidebarMode) => changeAppearance({ sidebarMode })} className="grid-cols-2" />
        </div>
        <PreferenceGroup label="Sidebar width" value={appearance.sidebarWidth} options={sidebarWidthOptions} onChange={(sidebarWidth) => changeAppearance({ sidebarWidth })} className="sm:grid-cols-3" />
        <ColorControl kind="sidebar" title="Sidebar color" description="Choose an independent navigation background." value={appearance.sidebarColor} defaultColor={palette.card} appliedColor={palette.sidebar} onChange={(sidebarColor) => changeAppearance({ sidebarColor })} resetLabel="Use card color" />
      </div>
    </div>
  );
}
