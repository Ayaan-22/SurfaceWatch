import type { Metadata } from "next";
import { ArrowRight, FileText, Globe2, Radar, ShieldCheck } from "lucide-react";
import { BrandMark, RadarVisual } from "@/components/auth/auth-layout";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { ThemeControl } from "@/components/system/theme-control";

const siteUrl = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://surface-watch-gamma.vercel.app").replace(/\/+$/, "");

export const metadata: Metadata = {
  alternates: { canonical: `${siteUrl}/` }
};

const features = [
  { title: "External asset inventory", text: "Track domains, subdomains, IPs, technologies, ports, and certificates over time.", icon: Globe2 },
  { title: "Risk-first findings", text: "Prioritize missing controls, expiring certificates, and exposed public services.", icon: ShieldCheck },
  { title: "Professional reports", text: "Export PDF and Excel reports with scan scope, evidence, and recommendations.", icon: FileText }
];

export default function LandingPage() {
  return (
    <main className="workspace-background min-h-screen overflow-hidden text-slate-100">
      <nav className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 py-5 sm:px-8">
        <BrandMark /><div className="flex items-center gap-2"><ThemeControl compact /><Button href="/login" variant="secondary">Sign in</Button><Button href="/register">Register</Button></div>
      </nav>
      <section className="surface-grid relative border-y border-white/10">
        <div className="mx-auto grid max-w-7xl items-center gap-10 px-5 py-16 sm:px-8 lg:grid-cols-[1.1fr_0.9fr] lg:py-24">
          <div className="reveal">
            <p className="mb-5 flex items-center gap-2 text-sm font-semibold text-cyan-200"><Radar size={17} /> External exposure monitoring</p>
            <h1 className="max-w-3xl text-4xl font-bold leading-[1.08] tracking-tight text-white sm:text-5xl xl:text-6xl">See your attack surface.<br /><span className="text-cyan-200">Know your exposure.</span></h1>
            <p className="mt-6 max-w-xl text-lg leading-8 text-slate-300">Monitor authorized public assets, discover security gaps, and turn scan evidence into clear remediation priorities.</p>
            <div className="mt-8 flex flex-wrap gap-3"><Button href="/register" className="h-12">Create a workspace <ArrowRight size={18} /></Button><Button href="/dashboard" variant="secondary" className="h-12">Open dashboard</Button></div>
            <p className="mt-6 flex items-center gap-2 text-sm text-slate-400"><ShieldCheck size={17} className="text-emerald-200" /> Authorized domains and IPs only</p>
          </div>
          <div className="reveal [--reveal-delay:120ms]"><RadarVisual /></div>
        </div>
      </section>
      <section className="mx-auto grid max-w-7xl gap-4 px-5 py-10 sm:px-8 md:grid-cols-3">
        {features.map((feature, index) => <div key={feature.title} className="reveal" style={{ animationDelay: `${100 + 75 * index}ms` }}><Card className="h-full"><span className="mb-5 grid h-11 w-11 place-items-center rounded-xl bg-cyan-300/10 text-cyan-200"><feature.icon size={22} /></span><h2 className="text-lg font-semibold text-white">{feature.title}</h2><p className="mt-3 text-sm leading-6 text-slate-400">{feature.text}</p></Card></div>)}
      </section>
      <footer className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-5 pb-6 text-xs text-slate-400 sm:px-8"><span>SurfaceWatch</span><Button href="/ethical-use" variant="secondary">Ethical use policy</Button></footer>
    </main>
  );
}
