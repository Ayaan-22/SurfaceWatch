import { ProjectsList } from "@/components/projects/projects-list";

export default function ProjectsPage() {
  return (
    <>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl font-semibold text-white">Projects</h1>
          <p className="mt-2 text-sm text-slate-400">Manage authorized scopes and their current exposure.</p>
        </div>
      </div>
      <ProjectsList />
    </>
  );
}
