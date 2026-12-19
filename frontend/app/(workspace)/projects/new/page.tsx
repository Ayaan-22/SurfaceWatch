import { ProjectForm } from "@/components/projects/project-form";

export default function NewProjectPage() {
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Create project</h1>
        <p className="mt-2 text-sm text-slate-400">Define a new authorized monitoring scope.</p>
      </div>
      <ProjectForm />
    </>
  );
}
