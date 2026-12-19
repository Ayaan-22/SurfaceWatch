"use client";

import { useState } from "react";
import { ArrowRight, Eye, EyeOff, LoaderCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import { login } from "@/lib/api";

export function LoginForm() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await login(email, password);
      const next = new URLSearchParams(window.location.search).get("next");
      const validNext = next && /^\/(dashboard|projects|scans|notifications|settings)(\/|$)/.test(next) && !next.includes("\\");
      router.push(validNext ? next : "/projects");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="space-y-5">
      <label className="block space-y-2 text-sm font-medium text-slate-300"><span>Email address</span><input type="email" required autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} className="h-12 w-full rounded-lg border border-white/15 bg-surface-900 px-3.5 outline-none focus:border-cyan-300" placeholder="you@company.com" /></label>
      <label className="block space-y-2 text-sm font-medium text-slate-300"><span>Password</span><span className="relative block"><input required autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} type={showPassword ? "text" : "password"} className="h-12 w-full rounded-lg border border-white/15 bg-surface-900 px-3.5 pr-12 outline-none focus:border-cyan-300" placeholder="Enter your password" /><button type="button" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? "Hide password" : "Show password"} className="absolute right-2 top-2 grid h-8 w-8 place-items-center rounded-md text-slate-400 hover:text-white">{showPassword ? <EyeOff size={18} /> : <Eye size={18} />}</button></span></label>
      {error && <p role="alert" className="rounded-lg border border-red-400/30 bg-red-500/10 p-3 text-sm text-red-100">{error}</p>}
      <button disabled={loading} type="submit" className="flex h-12 w-full items-center justify-center gap-2 rounded-lg bg-cyan-300 px-4 text-sm font-bold text-slate-950 hover:bg-cyan-200 disabled:opacity-60">{loading ? <LoaderCircle size={17} className="animate-spin" /> : <ArrowRight size={17} />}{loading ? "Signing in…" : "Sign in"}</button>
    </form>
  );
}
