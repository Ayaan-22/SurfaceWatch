"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { LogOut, LoaderCircle } from "lucide-react";
import { Card } from "@/components/ui/card";
import { notify } from "@/components/ui/toast";
import { PageLoader } from "@/components/ui/page-loader";
import { ApiError, apiFetch } from "@/lib/api";

export function AuthGate({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    setError(null);
    apiFetch("/auth/me")
      .then(() => { if (active) setReady(true); })
      .catch((err) => {
        if (!active) return;
        setReady(false);
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          router.replace(`/login?next=${encodeURIComponent(pathname)}`);
        } else {
          setError(err instanceof Error ? err.message : "Unable to verify your session.");
        }
      });
    return () => { active = false; };
  }, [pathname, router, retry]);

  if (!ready) {
    return (
      <main className="workspace-background grid min-h-screen place-items-center p-6 text-slate-100">
        <div className="w-full max-w-xl">
          {error ? (
            <Card>
              <h1 className="text-xl font-semibold text-white">Unable to connect</h1>
              <p role="alert" className="mt-3 text-sm text-slate-300">{error}</p>
              <button type="button" onClick={() => setRetry((previous) => previous + 1)} className="mt-5 rounded-lg bg-cyan-300 px-4 py-2 text-sm font-semibold text-slate-950">Try again</button>
            </Card>
          ) : <PageLoader title="Checking session" detail="Verifying access before opening the workspace." />}
        </div>
      </main>
    );
  }
  return children;
}

export function LogoutButton() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  async function signOut() {
    setBusy(true);
    try {
      await apiFetch("/auth/logout", { method: "POST" });
      router.replace("/login");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Could not sign out.", "error");
      setBusy(false);
    }
  }
  return (
    <button type="button" disabled={busy} onClick={signOut} className="flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium text-slate-400 hover:bg-white/8 hover:text-white disabled:opacity-60">
      {busy ? <LoaderCircle size={17} className="shrink-0 animate-spin" /> : <LogOut size={17} className="shrink-0" />}
      <span>Sign out</span>
    </button>
  );
}
