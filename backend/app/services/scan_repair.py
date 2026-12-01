from dataclasses import asdict, dataclass
from datetime import datetime, timezone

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


def manifest_outcome(row: ScanAssetResult) -> str:
    return "unresolved" if manifest_is_definitively_unresolved(row) else row.scan_status


def planned_stage_count(candidate_count: int, scan_profile: str) -> int:
    return candidate_count * (5 if scan_profile == "aggressive" else 4)


def summarize_manifests(rows: list[ScanAssetResult], scan_profile: str) -> dict[str, int]:
    """Calculate a scan's summary without changing persisted records."""
    severities: list[str] = []
    findings_count = checks_completed = checks_failed = checks_skipped = 0
    outcomes = [manifest_outcome(row) for row in rows]
    for row in rows:
        for observation in row.finding_observations or []:
            if not isinstance(observation, dict):
                continue
            findings_count += 1
            severity = observation.get("severity")
            if isinstance(severity, str):
                severities.append(severity)
        for check_name, check in (row.checks or {}).items():
            if isinstance(check, str):
                check = {"status": check}
            if not isinstance(check, dict):
                continue
            units = _stage_units(check_name, check)
            if check.get("status") == "completed":
                checks_completed += units
            elif check.get("status") in {"skipped", "not_run"}:
                checks_skipped += units
            elif check.get("status") in {"failed", "error", "limited", "partial"}:
                checks_failed += units

    resolved = sum(bool(row.ip_addresses) for row in rows)
    assessed = sum(outcome in {"completed", "partial"} for outcome in outcomes)
    planned = planned_stage_count(len(rows), scan_profile)
    return {
        "assets_discovered": len(rows),
        "assets_scanned": sum(outcome in _PROCESSED_ASSET_STATUSES for outcome in outcomes),
        "targets_resolved": resolved,
        "targets_unresolved": outcomes.count("unresolved"),
        "targets_assessed": assessed,
        "assets_failed": sum(outcome in _FAILED_ASSET_STATUSES for outcome in outcomes),
        "checks_completed": checks_completed,
        "checks_failed": checks_failed,
        "checks_skipped": checks_skipped,
        "coverage_percent": _percent(checks_completed, planned),
        "resolution_percent": _percent(resolved, len(rows)),
        "assessment_percent": _percent(assessed, resolved),
        "findings_created": findings_count,
        "risk_score": calculate_risk_score(severities)[0],
    }


def _percent(numerator: int, denominator: int) -> int:
    return min(100, round(numerator * 100 / denominator)) if denominator else 0


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def sync_scan_summary(db: Session, scan: Scan) -> None:
    """Recompute one scan from immutable manifests, with a legacy fallback."""
    result_rows = list(db.scalars(select(ScanAssetResult).where(ScanAssetResult.scan_id == scan.id)))
    if result_rows:
        for field, value in summarize_manifests(result_rows, scan.scan_profile).items():
            setattr(scan, field, value)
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
        if scan.finished_at and (
            project.last_scan_at is None or _aware(scan.finished_at) > _aware(project.last_scan_at)
        ):
            project.last_scan_at = scan.finished_at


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
