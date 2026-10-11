from dataclasses import asdict, dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Asset, Finding, Project, Scan, ScanAssetResult
from app.scanner.diagnostics import classify_diagnostic
from app.scanner.risk_engine import calculate_risk_score
from app.services.risk import sync_project_risk


TERMINAL_SCAN_STATUSES = ("completed", "partial", "cancelled", "failed")
_PROCESSED_ASSET_STATUSES = {
    "completed",
    "partial",
    "failed",
    "blocked",
    "unresolved",
    "timed_out",
    "cancelled",
    "not_scanned",
}
_FAILED_ASSET_STATUSES = {"failed", "timed_out", "not_scanned"}
_SUMMARY_FIELDS = (
    "assets_discovered",
    "assets_scanned",
    "targets_resolved",
    "targets_unresolved",
    "targets_assessed",
    "assets_failed",
    "checks_completed",
    "checks_failed",
    "checks_skipped",
    "coverage_percent",
    "resolution_percent",
    "assessment_percent",
    "findings_created",
    "risk_score",
)


@dataclass(frozen=True)
class HistoricalScanRepairResult:
    scans_examined: int
    scans_repaired: int
    projects_examined: int
    projects_repaired: int

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


def manifest_is_definitively_unresolved(row: ScanAssetResult) -> bool:
    """Identify definitive no-address outcomes without hiding real failures."""
    if row.scan_status == "unresolved":
        return True
    if row.scan_status != "failed" or row.ip_addresses:
        return False

    dns_check = (row.checks or {}).get("dns")
    if isinstance(dns_check, str):
        dns_status = dns_check
    elif isinstance(dns_check, dict):
        dns_status = dns_check.get("status")
    else:
        dns_status = None
    if dns_status != "completed":
        return False

    for diagnostic in row.errors or []:
        if not isinstance(diagnostic, dict):
            continue
        classification = classify_diagnostic(
            str(diagnostic.get("stage") or ""),
            str(diagnostic.get("error") or ""),
            error_type=(
                str(diagnostic.get("error_type") or diagnostic.get("kind"))
                if diagnostic.get("error_type") or diagnostic.get("kind")
                else None
            ),
            policy_event=diagnostic.get("policy_event"),
        )
        if classification["kind"] == "target_unresolved":
            return True
    return False


def _stage_units(check_name: str, check: dict) -> int:
    if check_name not in {"remaining", "scan"}:
        return 1
    try:
        return max(1, int(check.get("planned", 1)))
    except (TypeError, ValueError):
        return 1


def sync_scan_summary(db: Session, scan: Scan) -> None:
    """Recompute one scan from immutable manifests, with a legacy fallback."""
    result_rows = list(db.scalars(select(ScanAssetResult).where(ScanAssetResult.scan_id == scan.id)))
    if result_rows:
        severities: list[str] = []
        findings_count = 0
        checks_completed = 0
        checks_failed = 0
        checks_skipped = 0
        unresolved_rows = {row.id for row in result_rows if manifest_is_definitively_unresolved(row)}

        for row in result_rows:
            for observation in row.finding_observations or []:
                if isinstance(observation, dict):
                    severity = observation.get("severity")
                    if isinstance(severity, str):
                        severities.append(severity)
                findings_count += 1
            for check_name, raw_check in (row.checks or {}).items():
                if isinstance(raw_check, str):
                    check = {"status": raw_check}
                elif isinstance(raw_check, dict):
                    check = raw_check
                else:
                    continue
                units = _stage_units(check_name, check)
                if check.get("status") == "completed":
                    checks_completed += units
                elif check.get("status") in {"skipped", "not_run"}:
                    checks_skipped += units
                elif check.get("status") in {"failed", "error", "limited", "partial"}:
                    checks_failed += units

        expected_checks = 5 if scan.scan_profile == "aggressive" else 4
        scan.assets_discovered = len(result_rows)
        scan.assets_scanned = sum(row.scan_status in _PROCESSED_ASSET_STATUSES for row in result_rows)
        scan.targets_resolved = sum(bool(row.ip_addresses) for row in result_rows)
        scan.targets_unresolved = len(unresolved_rows)
        scan.targets_assessed = sum(row.scan_status in {"completed", "partial"} for row in result_rows)
        scan.assets_failed = sum(
            row.scan_status in _FAILED_ASSET_STATUSES and row.id not in unresolved_rows for row in result_rows
        )
        scan.findings_created = findings_count
        scan.checks_completed = checks_completed
        scan.checks_failed = checks_failed
        scan.checks_skipped = checks_skipped
        planned_checks = scan.assets_discovered * expected_checks
        scan.coverage_percent = min(100, round((checks_completed / planned_checks) * 100)) if planned_checks else 0
        scan.resolution_percent = (
            min(100, round((scan.targets_resolved / scan.assets_discovered) * 100))
            if scan.assets_discovered
            else 0
        )
        scan.assessment_percent = (
            min(100, round((scan.targets_assessed / scan.targets_resolved) * 100))
            if scan.targets_resolved
            else 0
        )
        scan.risk_score = calculate_risk_score(severities)[0]
    else:
        # Scans older than immutable manifests can only be repaired from the
        # legacy scan-owned rows. Do not invent resolution/check counters.
        scan.assets_scanned = (
            db.scalar(select(func.count()).select_from(Asset).where(Asset.scan_id == scan.id)) or 0
        )
        severities = list(db.scalars(select(Finding.severity).where(Finding.scan_id == scan.id)))
        scan.findings_created = len(severities)
        scan.risk_score = calculate_risk_score(severities)[0]

    project = db.get(Project, scan.project_id)
    if project is not None and scan.status in {"completed", "partial", "cancelled"}:
        sync_project_risk(db, project)
        project.last_scan_at = scan.finished_at or project.last_scan_at


def repair_stale_scan_summary(db: Session, scan: Scan) -> bool:
    if scan.status not in TERMINAL_SCAN_STATUSES:
        return False
    before = tuple(getattr(scan, field) for field in _SUMMARY_FIELDS)
    sync_scan_summary(db, scan)
    return before != tuple(getattr(scan, field) for field in _SUMMARY_FIELDS)


def repair_historical_scan_summaries(
    db: Session,
    *,
    scan_id: str | None = None,
    project_id: str | None = None,
) -> HistoricalScanRepairResult:
    """Repair terminal scans and affected project risk summaries atomically.

    Transaction ownership stays with the caller so a CLI can preview with a
    rollback or commit the entire selected scope as one operation.
    """
    statement = select(Scan).where(Scan.status.in_(TERMINAL_SCAN_STATUSES))
    if scan_id:
        statement = statement.where(Scan.id == scan_id)
    if project_id:
        statement = statement.where(Scan.project_id == project_id)
    scans = list(db.scalars(statement.order_by(Scan.created_at.asc()).with_for_update()))

    project_ids = sorted({scan.project_id for scan in scans})
    projects = [project for project_id_value in project_ids if (project := db.get(Project, project_id_value))]
    project_before = {
        project.id: (project.risk_score, project.risk_level, project.risk_status) for project in projects
    }

    repaired = sum(repair_stale_scan_summary(db, scan) for scan in scans)
    for project in projects:
        sync_project_risk(db, project)
    projects_repaired = sum(
        project_before[project.id] != (project.risk_score, project.risk_level, project.risk_status)
        for project in projects
    )
    db.flush()
    return HistoricalScanRepairResult(
        scans_examined=len(scans),
        scans_repaired=repaired,
        projects_examined=len(projects),
        projects_repaired=projects_repaired,
    )
