import { PageLoader } from "@/components/ui/page-loader";

export default function WorkspaceLoading() {
  return (
    <div className="relative">
      <div className="absolute -top-2 left-0 h-0.5 w-full overflow-hidden rounded bg-cyan-300/10">
        <div className="route-progress h-full w-1/3 rounded bg-cyan-300" />
      </div>
      <PageLoader title="Opening workspace" detail="Preparing the requested view." />
    </div>
  );
}
