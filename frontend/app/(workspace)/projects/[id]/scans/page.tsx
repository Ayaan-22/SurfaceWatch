import { ScansTable } from "@/components/projects/scans-table";

export default async function ScansPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Scan history</h1>
        <p className="mt-2 text-sm text-slate-400">Review recorded scans and their assessment coverage.</p>
      </div>
      <ScansTable projectId={id} />
    </>
  );
}
