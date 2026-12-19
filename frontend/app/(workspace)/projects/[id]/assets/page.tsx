import { AssetsTable } from "@/components/projects/assets-table";

export default async function AssetsPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Asset inventory</h1>
        <p className="mt-2 text-sm text-slate-400">Explore observed hosts, technologies and public services.</p>
      </div>
      <AssetsTable projectId={id} />
    </>
  );
}
