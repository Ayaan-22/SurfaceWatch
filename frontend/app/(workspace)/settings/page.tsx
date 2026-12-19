import { Card } from "@/components/ui/card";
import { ThemeControl } from "@/components/system/theme-control";
import { AppearanceControls } from "@/components/system/appearance-controls";
import { API_BASE_URL } from "@/lib/api";
import { Palette, Server } from "lucide-react";

export default function WorkspaceSettingsPage() {
  return (
    <div className="space-y-6">
      <div><h1 className="text-3xl font-semibold text-white">Workspace settings</h1><p className="mt-2 text-sm text-slate-400">Personalize your workspace and view connection details.</p></div>
      <Card>
        <h2 className="flex items-center gap-2 text-lg font-semibold text-white"><Palette size={19} className="text-cyan-200" /> Appearance</h2>
        <p className="mb-5 mt-2 text-sm text-slate-400">Customize your interface. Changes apply immediately and are saved on this device.</p>
        <AppearanceControls />
        <div className="mb-5 mt-8 border-t border-white/10 pt-6"><h3 className="text-base font-semibold text-white">Color theme</h3><p className="mt-1 text-sm text-slate-400">Choose a palette for the entire workspace.</p></div>
        <ThemeControl />
      </Card>
      <Card>
        <h2 className="flex items-center gap-2 text-lg font-semibold text-white"><Server size={19} className="text-cyan-200" /> API connection</h2>
        <p className="mb-4 mt-2 text-sm text-slate-400">Configured workspace endpoint</p>
        <code className="block break-all rounded-lg border border-white/10 bg-surface-950 p-4 text-sm text-slate-300">{API_BASE_URL}</code>
      </Card>
    </div>
  );
}
