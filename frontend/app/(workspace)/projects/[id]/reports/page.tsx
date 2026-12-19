import { ReportsClient } from "@/components/reports/reports-client";

export default async function ReportsPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Reports</h1>
        <p className="mt-2 text-sm text-slate-400">Generate and download scan-specific evidence reports.</p>
      </div>
      <ReportsClient projectId={id} />
    </>
  );
}
