"use client";

import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export type RiskTrendPoint = { date: string; score: number };
export type SeverityPoint = { name: string; value: number };

const severityColors = ["rgb(var(--red-400))", "rgb(var(--orange-400))", "rgb(var(--amber-400))", "rgb(var(--emerald-400))", "rgb(var(--slate-500))"];

export function RiskTrendChart({ data }: { data: RiskTrendPoint[] }) {
  const chartData = data.length ? data : [{ date: "No scans", score: 0 }];
  if (chartData.length === 1) {
    const point = chartData[0];
    return (
      <div className="flex min-h-[232px] flex-col justify-center rounded-xl bg-surface-950/60 p-5">
        <p className="text-xs font-medium text-slate-400">{point.date === "Current" ? "Current project risk" : "Recorded score"}</p>
        <p className="mt-2 text-4xl font-semibold tabular-nums text-white">{point.score}<span className="ml-1 text-lg font-normal text-slate-400">/100</span></p>
        <div className="mt-6 h-3 overflow-hidden rounded-full bg-surface-700"><div className="h-full rounded-full bg-cyan-300" style={{ width: `${Math.max(0, Math.min(100, point.score))}%` }} /></div>
        <div className="mt-2 flex justify-between text-xs text-slate-500"><span>0</span><span>100</span></div>
        <p className="mt-5 text-sm text-slate-400">{point.date === "Current" ? "No scan history available." : `Recorded ${point.date}. More scans will populate the trend.`}</p>
      </div>
    );
  }
  return (
    <div role="img" aria-label={`Risk score history: ${chartData.map((point) => `${point.date}: ${point.score}`).join(", ")}`}>
      <ResponsiveContainer width="100%" height={232}>
        <AreaChart data={chartData} margin={{ top: 10, left: -16, right: 16, bottom: 2 }}>
          <defs>
            <linearGradient id="riskFill" x1="0" x2="0" y1="0" y2="1">
              <stop offset="5%" stopColor="rgb(var(--cyan-300))" stopOpacity={0.27} />
              <stop offset="95%" stopColor="rgb(var(--cyan-300))" stopOpacity={0.01} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 5" vertical={false} />
          <XAxis dataKey="date" stroke="var(--chart-text)" fontSize={11} tickMargin={12} tickLine={false} axisLine={false} />
          <YAxis stroke="var(--chart-text)" fontSize={11} tickLine={false} axisLine={false} domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} />
          <Tooltip cursor={{ stroke: "rgb(var(--cyan-300) / .4)" }} contentStyle={{ background: "rgb(var(--surface-900))", color: "rgb(var(--foreground))", border: "1px solid var(--chart-grid)", borderRadius: 10, fontSize: "calc(0.75rem * var(--font-scale))" }} itemStyle={{ color: "rgb(var(--cyan-200))" }} />
          <Area name="Risk score" type="monotone" dataKey="score" stroke="rgb(var(--cyan-300))" fill="url(#riskFill)" strokeWidth={2.5} dot={chartData.length === 1} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityChart({ data }: { data: SeverityPoint[] }) {
  const total = data.reduce((sum, point) => sum + point.value, 0);
  let cursor = 0;
  const segments = data.map((point, index) => {
    const from = cursor;
    cursor += total ? point.value / total * 100 : 0;
    return `${severityColors[index]} ${from}% ${cursor}%`;
  });
  const background = total ? `conic-gradient(${segments.join(",")})` : "rgb(var(--surface-700))";

  return (
    <div className="flex min-h-[232px] flex-wrap items-center justify-center gap-4">
      <div className="relative grid h-32 w-32 shrink-0 place-items-center rounded-full" style={{ background }}>
        <div className="grid h-[101px] w-[101px] place-content-center rounded-full bg-surface-900 text-center">
          <span className="text-2xl font-semibold tabular-nums text-white">{total}</span>
          <span className="mt-1 text-xs text-slate-400">Total findings</span>
        </div>
      </div>
      <div className="min-w-[115px] flex-1 space-y-3">
        {data.map((point, index) => (
          <div key={point.name} className="flex items-center gap-2 text-sm">
            <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ backgroundColor: severityColors[index] }} />
            <span className="flex-1 text-slate-300">{point.name}</span>
            <span className="font-semibold tabular-nums text-white">{point.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
