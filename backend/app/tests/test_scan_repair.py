import json
import sys
from datetime import timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # noqa: F401
from app import cli
from app.database import Base
from app.models import Finding, Project, Scan, ScanAssetResult, User
from app.models.mixins import utc_now
from app.scanner.risk_engine import calculate_risk_score
from app.services.scan_repair import repair_historical_scan_summaries


def _session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _legacy_scan(db: Session) -> tuple[str, str]:
    user = User(email="legacy-repair@example.org", full_name="Legacy Repair", hashed_password="hash")
    project = Project(
        owner=user,
        company_name="Legacy Coverage Org",
        main_domain="example.org",
        risk_score=100,
        risk_level="critical",
        risk_status="attention_required",
    )
    scan = Scan(
        project=project,
        status="partial",
        scan_profile="safe",
        finished_at=utc_now(),
        assets_discovered=2,
        assets_scanned=2,
        assets_failed=2,
        checks_completed=8,
        checks_failed=0,
        coverage_percent=100,
        findings_created=99,
        risk_score=100,
    )
    db.add_all([user, project, scan])
    db.flush()

    # Pre-migration root outcomes were stored as failed and only had a plain
    # diagnostic. A completed DNS stage proves this was a definitive absence,
    # not an interrupted resolver attempt.
    unresolved = ScanAssetResult(
        project_id=project.id,
        scan=scan,
        hostname=project.main_domain,
        ip_addresses=[],
        source="dns_resolution",
        discovery_status="inactive",
        scan_status="failed",
        checks={
            "dns": {"status": "completed", "planned": 1, "completed": 1},
            "remaining": {"status": "skipped", "planned": 3, "completed": 0},
        },
        finding_observations=[],
        errors=[{"stage": "asset", "error": "example.org has no current A or AAAA resolution."}],
    )
    failed = ScanAssetResult(
        project_id=project.id,
        scan=scan,
        hostname="api.example.org",
        ip_addresses=["93.184.216.34"],
        source="certificate_transparency",
        discovery_status="active",
        scan_status="failed",
        checks={
            "dns": {"status": "completed", "planned": 1, "completed": 1},
            "remaining": {"status": "failed", "planned": 3, "completed": 0},
        },
        finding_observations=[{"title": "Exposed admin", "severity": "high"}],
        errors=[{"stage": "scan", "error": "scanner worker crashed after DNS completed"}],
    )
    now = utc_now()
    open_finding = Finding(
        project_id=project.id,
        scan_id=scan.id,
        title="Missing CSP",
        description="An open medium finding.",
        severity="medium",
        category="Headers",
        status="open",
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add_all([unresolved, failed, open_finding])
    db.commit()
    return scan.id, project.id


def test_historical_repair_restores_truthful_coverage_failure_and_risk() -> None:
    session_factory = _session_factory()
    with session_factory() as db:
        scan_id, project_id = _legacy_scan(db)
        latest_time = db.get(Scan, scan_id).finished_at + timedelta(hours=1)
        db.get(Project, project_id).last_scan_at = latest_time
        db.commit()

        result = repair_historical_scan_summaries(db, scan_id=scan_id)
        db.commit()
        scan = db.get(Scan, scan_id)
        project = db.get(Project, project_id)
        assert scan is not None
        assert project is not None
        # SQLite drops timezone information when reading DateTime values.
        # Stored timestamps represent UTC, as they do in PostgreSQL.
        assert project.last_scan_at is not None
        actual_time = project.last_scan_at
        if actual_time.tzinfo is None:
            actual_time = actual_time.replace(tzinfo=timezone.utc)
        if latest_time.tzinfo is None:
            latest_time = latest_time.replace(tzinfo=timezone.utc)
        assert actual_time.astimezone(timezone.utc) == latest_time.astimezone(timezone.utc)

        assert result.to_dict() == {
            "scans_examined": 1,
            "scans_repaired": 1,
            "projects_examined": 1,
            "projects_repaired": 1,
        }
        assert scan.targets_resolved == 1
        assert scan.targets_unresolved == 1
        assert scan.targets_assessed == 0
        assert scan.assets_failed == 1
        assert scan.checks_completed == 2
        assert scan.checks_failed == 3
        assert scan.checks_skipped == 3
        assert scan.coverage_percent == 25
        assert scan.resolution_percent == 50
        assert scan.assessment_percent == 0
        assert scan.findings_created == 1
        assert scan.risk_score == calculate_risk_score(["high"])[0]
        assert (project.risk_score, project.risk_level, project.risk_status) == (
            *calculate_risk_score(["medium"])[:2],
            "monitored",
        )

        second = repair_historical_scan_summaries(db, scan_id=scan_id)
        assert second.scans_repaired == 0
        assert second.projects_repaired == 0


def test_repair_cli_previews_by_default_and_requires_apply(monkeypatch, capsys) -> None:
    session_factory = _session_factory()
    with session_factory() as db:
        scan_id, _ = _legacy_scan(db)

    monkeypatch.setattr(cli, "SessionLocal", session_factory)
    monkeypatch.setattr(sys, "argv", ["surfacewatch", "repair-scan-summaries", "--scan-id", scan_id])
    cli.main()
    preview = json.loads(capsys.readouterr().out)
    assert preview["dry_run"] is True
    assert preview["scans_repaired"] == 1
    with session_factory() as db:
        assert db.get(Scan, scan_id).coverage_percent == 100

    monkeypatch.setattr(
        sys,
        "argv",
        ["surfacewatch", "repair-scan-summaries", "--scan-id", scan_id, "--apply"],
    )
    cli.main()
    applied = json.loads(capsys.readouterr().out)
    assert applied["applied"] is True
    with session_factory() as db:
        assert db.get(Scan, scan_id).coverage_percent == 25
