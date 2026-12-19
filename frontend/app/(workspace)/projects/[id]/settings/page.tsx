import { ProjectScopeSettings } from "@/components/projects/project-scope-settings";

export default async function SettingsPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Settings</h1>
        <p className="mt-2 text-sm text-slate-400">Manage authorization and approved monitoring profiles.</p>
      </div>
      <ProjectScopeSettings projectId={id} />
    </>
  );
}
