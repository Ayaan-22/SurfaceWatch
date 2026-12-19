import { cn } from "@/lib/utils";

export function Card({ className, children }: { className?: string; children: React.ReactNode }) {
  return (
    <section className={cn("panel min-w-0 rounded-xl border border-white/10 bg-surface-900 p-[var(--panel-padding)]", className)}>
      {children}
    </section>
  );
}
