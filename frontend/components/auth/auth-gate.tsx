"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { PageLoader } from "@/components/ui/page-loader";
import { apiFetch } from "@/lib/api";

export function AuthGate({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let active = true;
    setReady(false);
    apiFetch("/auth/me")
      .then(() => {
        if (active) setReady(true);
      })
      .catch(() => {
        if (active) router.replace(`/login?next=${encodeURIComponent(pathname)}`);
      });
    return () => { active = false; };
  }, [pathname, router]);

  if (!ready) {
    return (
      <main className="min-h-screen bg-surface-950 p-6 text-slate-100">
        <PageLoader title="Checking session" detail="Verifying access before opening the workspace." />
      </main>
    );
  }
  return children;
}

export function LogoutButton() {
  const router = useRouter();
  async function signOut() {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } finally {
      router.replace("/login");
    }
  }
  return (
    <button
      onClick={signOut}
      className="rounded-md border border-white/12 bg-white/8 px-3 py-2 text-sm text-slate-100 transition hover:bg-white/12"
    >
      Logout
    </button>
  );
}
