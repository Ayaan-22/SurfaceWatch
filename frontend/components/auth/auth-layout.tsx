import { Radar, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { ThemeControl } from "@/components/system/theme-control";

export function BrandMark() {
  return <Link href="/" className="inline-flex items-center gap-3 text-lg font-bold tracking-tight text-white"><span className="grid h-10 w-10 place-items-center rounded-xl bg-cyan-300 text-slate-950"><Radar size={23} /></span>SurfaceWatch</Link>;
}

export function RadarVisual() {
  return (
    <div aria-hidden="true" className="relative mx-auto aspect-square w-full max-w-[350px] overflow-hidden rounded-full border border-cyan-300/30 bg-surface-950/60 shadow-[0_0_70px_rgb(var(--cyan-300)/.08)]">
      {[25, 50, 75].map((size) => <span key={size} className="absolute left-1/2 top-1/2 rounded-full border border-cyan-300/15" style={{ width: `${size}%`, height: `${size}%`, transform: "translate(-50%, -50%)" }} />)}
      <span className="absolute inset-x-0 top-1/2 h-px bg-cyan-300/20" />
      <span className="absolute inset-y-0 left-1/2 w-px bg-cyan-300/20" />
      <div className="radar-sweep absolute inset-0 rounded-full" style={{ background: "conic-gradient(from 0deg, transparent 0deg 280deg, rgb(var(--cyan-300) / .18) 359deg, transparent 360deg)" }} />
      <div className="absolute left-1/2 top-1/2 h-1.5 w-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-cyan-300" />
      {[[29, 42], [68, 31], [72, 66], [42, 74], [58, 49]].map(([left, top], index) => (
        <span key={left} className="absolute h-2 w-2 rounded-full bg-cyan-300 shadow-[0_0_14px_rgb(var(--cyan-300)/.7)]" style={{ left: `${left}%`, top: `${top}%` }}><span className="radar-pulse absolute -inset-2 rounded-full border border-cyan-300" style={{ animationDelay: `${index * 260}ms` }} /></span>
      ))}
    </div>
  );
}

export function AuthLayout({ title, description, children, footer }: { title: string; description: string; children: React.ReactNode; footer: React.ReactNode }) {
  return (
    <main className="workspace-background min-h-screen text-slate-100 lg:grid lg:grid-cols-[.95fr_1.05fr]">
      <div className="surface-grid relative hidden min-h-screen flex-col justify-between overflow-hidden border-r border-white/10 bg-surface-900 p-12 lg:flex xl:p-16">
        <header className="relative z-10"><BrandMark /></header>
        <div className="relative z-10">
          <RadarVisual />
          <h2 className="mt-10 max-w-md text-4xl font-semibold leading-tight text-white">Know your external attack surface.</h2>
          <p className="mt-4 max-w-md text-sm leading-6 text-slate-300">Discover public assets, understand exposure, and track changes across your approved monitoring scope.</p>
        </div>
        <p className="flex items-center gap-2 text-sm text-slate-400"><ShieldCheck size={18} className="text-emerald-200" /> Authorized monitoring only</p>
      </div>
      <div className="relative flex min-h-screen flex-col justify-center px-6 py-12 sm:px-12">
        <div className="absolute right-5 top-5 sm:right-8 sm:top-8"><ThemeControl compact /></div>
        <div className="page-enter mx-auto w-full max-w-[410px]">
          <div className="mb-9 lg:hidden"><BrandMark /></div>
          <h1 className="text-3xl font-semibold text-white sm:text-4xl">{title}</h1>
          <p className="mt-3 text-sm leading-6 text-slate-400">{description}</p>
          <div className="mt-8">{children}</div>
          <div className="mt-7 border-t border-white/10 pt-5 text-center text-sm text-slate-400">{footer}</div>
          <Link href="/ethical-use" className="mt-8 block text-center text-xs text-slate-500 hover:text-cyan-200">Ethical use policy</Link>
        </div>
      </div>
    </main>
  );
}
