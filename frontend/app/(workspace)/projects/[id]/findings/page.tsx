import { FindingsTable } from "@/components/projects/findings-table";

export default async function FindingsPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Findings</h1>
        <p className="mt-2 text-sm text-slate-400">Review exposure evidence and track remediation.</p>
      </div>
      <FindingsTable projectId={id} />
    </>
  );
}
