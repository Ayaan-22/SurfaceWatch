"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { Bell, ChevronRight, FileText, FolderKanban, Globe2, LayoutDashboard, Menu, PanelLeftClose, PanelLeftOpen, Plus, Radar, ScanLine, Settings, ShieldAlert, ShieldCheck, X } from "lucide-react";
import Link from "next/link";
import { AuthGate, LogoutButton } from "@/components/auth/auth-gate";
import { NotificationBell } from "@/components/notifications/notification-bell";
import { ThemeControl, useAppearance } from "@/components/system/theme-control";
import { Button } from "@/components/ui/button";
import { apiFetch, type Project, type Report } from "@/lib/api";
import { REPORTS_CHANGED_EVENT, selectReportProjectId } from "@/lib/report-navigation";
import { cn } from "@/lib/utils";

const projectTabs = [
  { name: "Overview", path: "", Icon: LayoutDashboard },
  { name: "Assets", path: "/assets", Icon: Globe2 },
  { name: "Findings", path: "/findings", Icon: ShieldAlert },
  { name: "Scans", path: "/scans", Icon: ScanLine },
  { name: "Reports", path: "/reports", Icon: FileText },
  { name: "Scope settings", path: "/settings", Icon: Settings }
];

export function AppShell({ children }: { children: React.ReactNode }) {
  return <AuthGate><Workspace>{children}</Workspace></AuthGate>;
}

function Workspace({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectLoadState, setProjectLoadState] = useState<"loading" | "ready" | "error">("loading");
  const [reportRevision, setReportRevision] = useState(0);
  const [reportAvailability, setReportAvailability] = useState<{ projectKey: string; status: "loading" | "ready" | "error"; readyProjectIds: string[] }>({ projectKey: "", status: "loading", readyProjectIds: [] });
  const { appearance, changeAppearance } = useAppearance();
  const sidebarCollapsed = appearance.sidebarMode === "icons";
  const [mobileOpen, setMobileOpen] = useState(false);
  const id = /^\/projects\/([^/]+)/.exec(pathname)?.[1];
  const currentProjectId = id && id !== "new" ? id : null;
  const currentProject = projects.find((project) => project.id === currentProjectId);
  const projectKey = projects.map((project) => project.id).join(",");
  const reportsId = projectLoadState === "ready" && reportAvailability.projectKey === projectKey
    ? selectReportProjectId(currentProjectId, reportAvailability.readyProjectIds)
    : null;

  useEffect(() => {
    let active = true;
    apiFetch<Project[]>("/projects").then((rows) => {
      if (active) { setProjects(rows); setProjectLoadState("ready"); }
    }).catch(() => { if (active) setProjectLoadState("error"); });
    return () => { active = false; };
  }, [pathname]);

  useEffect(() => {
    if (projectLoadState !== "ready") return;
    let active = true;
    const ids = projectKey ? projectKey.split(",") : [];
    if (!ids.length) {
      setReportAvailability({ projectKey, status: "ready", readyProjectIds: [] });
      return;
    }
    setReportAvailability((current) => current.projectKey === projectKey ? { ...current, status: "loading" } : { projectKey, status: "loading", readyProjectIds: [] });
    Promise.allSettled(ids.map(async (projectId) => ({
      projectId,
      reports: await apiFetch<Report[]>(`/projects/${projectId}/reports`)
    }))).then((results) => {
      if (!active) return;
      const readyProjectIds = results.flatMap((result) => result.status === "fulfilled" && result.value.reports.some((report) => report.status === "ready") ? [result.value.projectId] : []);
      setReportAvailability({ projectKey, status: results.some((result) => result.status === "rejected") ? "error" : "ready", readyProjectIds });
    });
    return () => { active = false; };
  }, [projectKey, projectLoadState, reportRevision]);

  useEffect(() => {
    function refresh() { setReportRevision((previous) => previous + 1); }
    window.addEventListener(REPORTS_CHANGED_EVENT, refresh);
    window.addEventListener("focus", refresh);
    return () => {
      window.removeEventListener(REPORTS_CHANGED_EVENT, refresh);
      window.removeEventListener("focus", refresh);
    };
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    function onEscape(event: KeyboardEvent) {
      if (event.key === "Escape") setMobileOpen(false);
    }
    window.addEventListener("keydown", onEscape);
    return () => window.removeEventListener("keydown", onEscape);
  }, []);

  function toggleSidebar() {
    changeAppearance({ sidebarMode: sidebarCollapsed ? "expanded" : "icons" });
  }

  const isReport = Boolean(currentProjectId && pathname.endsWith("/reports"));
  const reportsActive = isReport && reportsId === currentProjectId;
  const reportsDisabledReason = projectLoadState === "error" || reportAvailability.status === "error"
    ? "Unable to check reports. Open a project's Reports tab to try again."
    : projectLoadState === "loading" || reportAvailability.projectKey !== projectKey || reportAvailability.status === "loading"
      ? "Checking report availability."
      : !projects.length
        ? "No projects yet. Create a project to generate reports."
        : "No generated reports yet. Open a project's Reports tab to create one.";
  const nav = [
    { label: "Dashboard", href: "/dashboard", Icon: LayoutDashboard, active: pathname === "/dashboard" },
    { label: "Projects", href: "/projects", Icon: FolderKanban, active: (pathname.startsWith("/projects") && !reportsActive) || pathname.startsWith("/scans/") },
    { label: "Reports", href: reportsId ? `/projects/${reportsId}/reports` : null, Icon: FileText, active: reportsActive },
    { label: "Notifications", href: "/notifications", Icon: Bell, active: pathname === "/notifications" },
    { label: "Settings", href: "/settings", Icon: Settings, active: pathname === "/settings" }
  ];

  const activeTab = projectTabs.find((tab) => pathname === `/projects/${currentProjectId}${tab.path}`);
  const pageName = currentProjectId ? activeTab?.name ?? "Project" : id === "new" ? "New project" : pathname.startsWith("/scans/") ? "Scan detail" : nav.find((item) => item.active)?.label ?? "Workspace";

  function navigation(compact: boolean) {
    return (
      <nav aria-label="Workspace navigation" className="space-y-1.5">
        {nav.map(({ label, href, Icon, active }) => {
          const baseClass = cn("group relative flex min-h-[var(--nav-item-height)] items-center gap-3 rounded-lg border border-transparent px-3 text-sm font-medium transition", compact && "justify-center px-0");
          if (!href) return (
            <span key={label} role="link" aria-disabled="true" aria-label={label} title={reportsDisabledReason} className={cn(baseClass, "cursor-not-allowed text-slate-500 opacity-60")}>
              <Icon size={19} className="shrink-0" /><span className={compact ? "sr-only" : "flex-1"}>{label}</span>
            </span>
          );
          return (
            <Link key={label} href={href} title={compact ? label : undefined} aria-current={active ? "page" : undefined} className={cn(baseClass, active ? "border-cyan-300/15 bg-cyan-300/10 text-cyan-200" : "text-slate-400 hover:bg-white/8 hover:text-white")}>
              {active && <span className="workspace-nav-indicator absolute -left-1 h-6 w-0.5 rounded-full bg-cyan-300" />}
              <Icon size={19} className={cn("shrink-0", active && "drop-shadow-[0_0_6px_rgb(var(--cyan-300)/.25)]")} />
              <span className={compact ? "sr-only" : "flex-1"}>{label}</span>
              {!compact && active && <ChevronRight size={14} className="opacity-65" />}
            </Link>
          );
        })}
      </nav>
    );
  }

  return (
    <div data-sidebar-collapsed={sidebarCollapsed} className="workspace-shell workspace-background min-h-screen text-slate-100">
      <a href="#workspace-content" className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[120] focus:rounded-lg focus:bg-cyan-300 focus:p-3 focus:text-slate-950">Skip to content</a>
      <aside className="workspace-sidebar fixed inset-y-0 z-30 hidden w-[var(--workspace-sidebar-width)] flex-col overflow-x-hidden overflow-y-auto border-white/10 px-3 py-5 lg:flex">
        <div className={cn("flex min-w-0 items-center gap-3", sidebarCollapsed ? "flex-col" : "justify-between")}>
          <Link href="/dashboard" className="flex min-w-0 items-center gap-3 rounded-lg px-1" aria-label="SurfaceWatch dashboard">
            <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-cyan-300 text-slate-950 shadow-sm"><Radar size={23} strokeWidth={2.3} /></span>
            {!sidebarCollapsed && <span className="min-w-0"><span className="block truncate text-base font-bold tracking-tight text-white">SurfaceWatch</span><span className="block truncate text-xs text-slate-400">Exposure monitoring</span></span>}
          </Link>
          <button type="button" onClick={toggleSidebar} className="grid h-8 w-8 shrink-0 place-items-center rounded-lg text-slate-400 hover:bg-white/8 hover:text-white" aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"} title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}>
            {sidebarCollapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
          </button>
        </div>
        <div className="mt-9">
          {!sidebarCollapsed && <p className="mb-3 px-3 text-[length:calc(0.6875rem*var(--font-scale))] font-semibold uppercase tracking-[.13em] text-slate-500">Workspace</p>}
          {navigation(sidebarCollapsed)}
        </div>
        <div className="mt-auto space-y-3">
          <Link href="/ethical-use" title="Authorized use policy" className={cn("flex items-center gap-3 rounded-xl border border-emerald-400/20 bg-emerald-500/8 text-emerald-100 hover:bg-emerald-500/12", sidebarCollapsed ? "justify-center p-3" : "p-3.5")}>
            <ShieldCheck size={20} className="shrink-0 text-emerald-200" />
            {!sidebarCollapsed && <span><span className="block text-xs font-semibold">Authorized use only</span><span className="mt-1 block text-[length:calc(0.6875rem*var(--font-scale))] leading-4 text-slate-400">Monitor approved external assets.</span></span>}
          </Link>
          <div className={cn("border-t border-white/10 pt-2", sidebarCollapsed && "[&_button]:justify-center [&_button]:px-0 [&_button_span]:sr-only")}><LogoutButton /></div>
        </div>
      </aside>
      <main className="workspace-main min-w-0">
        <header className="sticky top-0 z-20 border-b border-white/10 bg-surface-950/95 backdrop-blur-xl">
          <div className="flex h-[68px] items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
            <div className="flex min-w-0 items-center gap-3">
              <button type="button" onClick={() => setMobileOpen(!mobileOpen)} aria-label={mobileOpen ? "Close navigation" : "Open navigation"} aria-expanded={mobileOpen} aria-controls="mobile-navigation" className="grid h-10 w-10 shrink-0 place-items-center rounded-lg border border-white/10 text-slate-300 lg:hidden">{mobileOpen ? <X size={20} /> : <Menu size={20} />}</button>
              <Link href="/dashboard" aria-label="SurfaceWatch overview" title="SurfaceWatch" className="hidden h-9 w-9 shrink-0 place-items-center rounded-lg bg-cyan-300 text-slate-950 shadow-sm sm:grid"><Radar size={21} strokeWidth={2.3} /></Link>
              <div className="flex min-w-0 items-center gap-2 text-sm">
                <span className="hidden shrink-0 text-slate-400 sm:block">Workspace</span><ChevronRight size={14} className="hidden shrink-0 text-slate-500 sm:block" />
                {currentProjectId && <><Link href={`/projects/${currentProjectId}`} className="hidden max-w-[220px] truncate font-medium text-slate-300 hover:text-cyan-200 md:block">{currentProject?.company_name ?? "Project"}</Link><ChevronRight size={14} className="hidden shrink-0 text-slate-500 md:block" /></>}
                <span className="truncate font-semibold text-white">{pageName}</span>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-2 sm:gap-3">
              <ThemeControl compact />
              <NotificationBell />
              <Button href="/projects/new" className="h-10 px-2.5 sm:px-4"><Plus size={17} /><span className="hidden sm:inline">New project</span><span className="sr-only sm:hidden">New project</span></Button>
            </div>
          </div>
          {mobileOpen && <div id="mobile-navigation" className="workspace-mobile-navigation popover-enter border-t border-white/10 px-4 py-4 lg:hidden">{navigation(false)}<div className="mt-3 border-t border-white/10 pt-2"><LogoutButton /></div></div>}
          {currentProjectId && (
            <nav aria-label="Project navigation" className="flex gap-1 overflow-x-auto px-4 sm:px-6 lg:px-8">
              {projectTabs.map(({ name, path, Icon }) => {
                const href = `/projects/${currentProjectId}${path}`;
                const active = pathname === href;
                return <Link key={name} href={href} aria-current={active ? "page" : undefined} className={cn("flex shrink-0 items-center gap-2 border-b-2 px-3 py-3 text-xs font-semibold sm:text-sm", active ? "border-cyan-300 text-cyan-200" : "border-transparent text-slate-400 hover:text-white")}><Icon size={15} />{name}</Link>;
              })}
            </nav>
          )}
        </header>
        <div id="workspace-content" key={pathname} className="page-enter mx-auto min-w-0 max-w-[1800px] px-[var(--workspace-padding)] py-[var(--workspace-padding-y)] sm:px-[var(--workspace-padding-medium)] lg:px-[var(--workspace-padding-large)] lg:py-[var(--workspace-padding-y-large)]">{children}</div>
      </main>
    </div>
  );
}
