from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Body, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.database import SessionLocal
from app.models import Notification, Project, Scan, ScanAssetResult, ScanLog
from app.models.mixins import utc_now
from app.routes.deps import CurrentUser, DbSession, get_owned_project
from app.scanner.diagnostics import aggregate_diagnostics, classify_diagnostic
from app.scanner.orchestrator import run_project_scan
from app.schemas.scan import ScanAssetResultRead, ScanLogRead, ScanRead, ScanStartRequest
from app.services.audit import record_audit
from app.services.scan_repair import manifest_outcome
from app.services.scan_repair import repair_stale_scan_summary as _repair_stale_scan_summary
from app.services.scan_repair import sync_scan_summary as _sync_scan_summary

router = APIRouter(tags=["scans"])


def _to_aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _run_scan_task(scan_id: str) -> None:
    db = SessionLocal()
    try:
        run_project_scan(scan_id, db)
    finally:
        db.close()


def _active_project_scan(db: DbSession, project_id: str) -> Scan | None:
    return db.scalar(
        select(Scan)
        .where(
            Scan.project_id == project_id,
            Scan.status.in_(["queued", "pending", "claimed", "running"]),
        )
        .order_by(Scan.created_at.asc())
    )


def _validate_scan_authorization(project: Project, scan_profile: str) -> None:
    if not project.authorization_confirmed:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Authorization confirmation is required.")
    if project.authorization_expires_at is None or _to_aware_utc(project.authorization_expires_at) <= utc_now():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Authorization has expired or is missing an expiry.")
    if scan_profile == "aggressive" and project.max_scan_profile != "aggressive":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Aggressive scans require project authorization scope to allow aggressive scanning.",
        )


def _scan_notification(db: DbSession, user_id: str, scan: Scan) -> Notification | None:
    notifications = db.scalars(
        select(Notification).where(
            Notification.user_id == user_id,
            Notification.project_id == scan.project_id,
            Notification.notification_type.in_(["scan_completed", "scan_cancelled"]),
        )
    )
    for notification in notifications:
        metadata = notification.metadata_json or {}
        if isinstance(metadata, dict) and metadata.get("scan_id") == scan.id:
            return notification
    return None


def _upsert_cancelled_scan_notification(db: DbSession, project: Project, scan: Scan, user_id: str) -> None:
    notification = _scan_notification(db, user_id, scan)
    if notification is None:
        notification = Notification(
            user_id=user_id,
            project_id=project.id,
            title="Scan cancelled",
            message=f"{project.company_name} scan was cancelled after {scan.assets_scanned} assets. Risk score: {scan.risk_score}.",
            notification_type="scan_cancelled",
            metadata_json={"scan_id": scan.id, "risk_score": scan.risk_score},
        )
        db.add(notification)
        return

    notification.title = "Scan cancelled"
    notification.message = f"{project.company_name} scan was cancelled after {scan.assets_scanned} assets. Risk score: {scan.risk_score}."
    notification.notification_type = "scan_cancelled"
    notification.metadata_json = {"scan_id": scan.id, "risk_score": scan.risk_score}
    notification.is_read = False


@router.post("/projects/{project_id}/scans", response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
def start_scan(
    project_id: str,
    background_tasks: BackgroundTasks,
    db: DbSession,
    current_user: CurrentUser,
    payload: ScanStartRequest | None = Body(default=None),
) -> Scan:
    project = get_owned_project(project_id, db, current_user)
    scan_profile = payload.scan_profile if payload is not None else "safe"
    _validate_scan_authorization(project, scan_profile)
    active_scan = _active_project_scan(db, project.id)
    if active_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan {active_scan.id} is already {active_scan.status} for this project.",
        )
    settings = get_settings()
    scan = Scan(project_id=project.id, status="queued", trigger="manual", scan_profile=scan_profile, started_at=None)
    db.add(scan)
    record_audit(db, "scan.started", current_user.id, "project", project.id, metadata={"scan_profile": scan_profile})
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Another active scan was created for this project.") from exc
    db.refresh(scan)
    if settings.inline_scan_runner:
        background_tasks.add_task(_run_scan_task, scan.id)
    return scan


@router.get("/projects/{project_id}/scans", response_model=list[ScanRead])
def list_project_scans(project_id: str, db: DbSession, current_user: CurrentUser) -> list[Scan]:
    project = get_owned_project(project_id, db, current_user)
    return list(db.scalars(select(Scan).where(Scan.project_id == project.id).order_by(Scan.created_at.desc())))


@router.get("/scans/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: str, db: DbSession, current_user: CurrentUser) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_owned_project(scan.project_id, db, current_user)
    if _repair_stale_scan_summary(db, scan):
        db.commit()
        db.refresh(scan)
    return scan


@router.get("/scans/{scan_id}/results", response_model=list[ScanAssetResultRead])
def get_scan_results(scan_id: str, db: DbSession, current_user: CurrentUser) -> list[ScanAssetResultRead]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_owned_project(scan.project_id, db, current_user)
    rows = list(
        db.scalars(
            select(ScanAssetResult)
            .where(ScanAssetResult.scan_id == scan.id)
            .order_by(ScanAssetResult.hostname.asc())
        )
    )
    # Normalize historical manifests at the API boundary without deleting raw
    # endpoint observations or mutating the immutable stored record.
    return [
        ScanAssetResultRead.model_validate(row).model_copy(
            update={"scan_status": manifest_outcome(row), "errors": aggregate_diagnostics(row.errors or [])}
        )
        for row in rows
    ]


@router.get("/scans/{scan_id}/logs", response_model=list[ScanLogRead])
def get_scan_logs(scan_id: str, db: DbSession, current_user: CurrentUser) -> list[ScanLog]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_owned_project(scan.project_id, db, current_user)
    return list(db.scalars(select(ScanLog).where(ScanLog.scan_id == scan.id).order_by(ScanLog.created_at.asc())))


@router.post("/scans/{scan_id}/cancel", response_model=ScanRead)
def cancel_scan(scan_id: str, db: DbSession, current_user: CurrentUser) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    project = get_owned_project(scan.project_id, db, current_user)
    if scan.status not in {"queued", "pending", "claimed", "running"}:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Only queued, claimed, or running scans can be cancelled.")
    scan.status = "cancelled"
    scan.finished_at = utc_now()
    scan.worker_token = None
    scan.heartbeat_at = scan.finished_at
    cancellation_reason = "Scan cancelled by the user before this target completed."
    classification = classify_diagnostic("scan", cancellation_reason, policy_event="scan_cancelled")
    stages = ["dns", "ports", "http", "tls"]
    if scan.scan_profile == "aggressive":
        stages.append("web_exposure")
    unfinished = list(
        db.scalars(
            select(ScanAssetResult).where(
                ScanAssetResult.scan_id == scan.id,
                ScanAssetResult.scan_status.in_(["pending", "running"]),
            )
        )
    )
    for result in unfinished:
        existing_checks = result.checks if isinstance(result.checks, dict) else {}
        result.checks = {
            stage: existing_checks.get(stage)
            if isinstance(existing_checks.get(stage), dict)
            and existing_checks[stage].get("status") in {"completed", "failed", "limited", "partial", "skipped"}
            else {
                "status": "skipped",
                "planned": 1,
                "completed": 0,
                "error": cancellation_reason,
            }
            for stage in stages
        }
        result.scan_status = "cancelled"
        result.finished_at = scan.finished_at
        result.errors = [
            *(result.errors or []),
            {
                "stage": "scan",
                "error": cancellation_reason,
                "policy_event": "scan_cancelled",
                **classification,
            },
        ]
    _sync_scan_summary(db, scan)
    _upsert_cancelled_scan_notification(db, project, scan, current_user.id)
    record_audit(db, "scan.cancelled", current_user.id, "scan", scan.id)
    db.commit()
    db.refresh(scan)
    return scan


@router.post("/scans/{scan_id}/retry", response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
def retry_scan(scan_id: str, background_tasks: BackgroundTasks, db: DbSession, current_user: CurrentUser) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    project = get_owned_project(scan.project_id, db, current_user)
    _validate_scan_authorization(project, scan.scan_profile)
    active_scan = _active_project_scan(db, project.id)
    if active_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan {active_scan.id} is already {active_scan.status} for this project.",
        )
    retry = Scan(project_id=project.id, status="queued", trigger="retry", scan_profile=scan.scan_profile)
    db.add(retry)
    record_audit(db, "scan.retried", current_user.id, "scan", scan.id)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Another active scan was created for this project.") from exc
    db.refresh(retry)
    if get_settings().inline_scan_runner:
        background_tasks.add_task(_run_scan_task, retry.id)
    return retry
