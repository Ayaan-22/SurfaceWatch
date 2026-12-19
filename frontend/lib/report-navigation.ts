export const REPORTS_CHANGED_EVENT = "surfacewatch:reports-changed";

export function selectReportProjectId(currentProjectId: string | null, availableProjectIds: readonly string[]) {
  return currentProjectId && availableProjectIds.includes(currentProjectId) ? currentProjectId : availableProjectIds[0] ?? null;
}
