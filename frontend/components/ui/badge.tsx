import { cn, riskTone } from "@/lib/utils";

export function Badge({ children, tone = "info" }: { children: React.ReactNode; tone?: string }) {
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold capitalize", riskTone(tone))}>
      <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-current" />{children}
    </span>
  );
}
