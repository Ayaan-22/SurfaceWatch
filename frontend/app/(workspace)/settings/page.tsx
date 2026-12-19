import { Card } from "@/components/ui/card";
import { ThemeControl } from "@/components/system/theme-control";
import { AppearanceControls } from "@/components/system/appearance-controls";
import { Palette } from "lucide-react";

export default function WorkspaceSettingsPage() {
  return (
    <div className="space-y-6">
      <div><h1 className="text-3xl font-semibold text-white">Workspace settings</h1><p className="mt-2 text-sm text-slate-400">Personalize the look and feel of your workspace.</p></div>
      <Card>
        <h2 className="flex items-center gap-2 text-lg font-semibold text-white"><Palette size={19} className="text-cyan-200" /> Appearance</h2>
        <p className="mb-5 mt-2 text-sm text-slate-400">Customize your interface. Changes apply immediately and are saved on this device.</p>
        <AppearanceControls />
        <div className="mb-5 mt-8 border-t border-white/10 pt-6"><h3 className="text-base font-semibold text-white">Color theme</h3><p className="mt-1 text-sm text-slate-400">Choose a palette for the entire workspace.</p></div>
        <ThemeControl />
      </Card>
    </div>
  );
}
