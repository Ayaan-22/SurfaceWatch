from collections.abc import Generator
from contextlib import contextmanager
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # noqa: F401
from app.config import get_settings
from app.database import Base, get_db
from app.main import app
from app.models import Project, Scan, ScanAssetResult, User
from app.models.mixins import utc_now
from app.scanner import orchestrator, worker
from app.scanner.subdomains import DiscoveryResult, DiscoverySourceStatus, SubdomainCandidate


@contextmanager
def _client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield client, TestingSessionLocal
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def _register_and_login(client: TestClient, email: str) -> dict[str, str]:
    register_response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Scan Result Tester", "password": "StrongPass123!"},
    )
    assert register_response.status_code == 201
    login_response = client.post("/api/v1/auth/login", json={"email": email, "password": "StrongPass123!"})
    assert login_response.status_code == 200
    return {"Authorization": f"Bearer {login_response.json()['access_token']}"}


def test_scan_results_are_complete_and_owner_checked() -> None:
    with _client() as (client, session_factory):
        owner_headers = _register_and_login(client, "results-owner@example.org")
        outsider_headers = _register_and_login(client, "results-outsider@example.org")

        with session_factory() as db:
            owner = db.scalar(select(User).where(User.email == "results-owner@example.org"))
            assert owner is not None
            project = Project(
                owner_id=owner.id,
                company_name="Result Coverage Org",
                main_domain="example.org",
                authorization_confirmed=True,
                authorization_contact="owner@example.org",
                authorization_expires_at=utc_now() + timedelta(days=30),
            )
            scan = Scan(
                project=project,
                status="completed",
                assets_discovered=1,
                checks_completed=3,
                coverage_percent=75,
                discovery_metadata={"sources": {"certificate_transparency": "completed"}},
            )
            db.add_all([project, scan])
            db.flush()
            result = ScanAssetResult(
                project_id=project.id,
                scan=scan,
                hostname="api.example.org",
                ip_addresses=["93.184.216.34"],
                source="certificate_transparency",
                discovery_status="active",
                scan_status="completed",
                risk_level="medium",
                checks={"http": "completed", "tls": "completed", "ports": "completed"},
                http_observations=[{"url": "https://api.example.org", "status_code": 200}],
                tls_observations=[{"status": "healthy"}],
                port_observations=[{"port": 443, "status": "open"}],
                finding_observations=[{"title": "Missing CSP", "severity": "medium"}],
            )
            db.add(result)
            db.commit()
            scan_id = scan.id

        scan_response = client.get(f"/api/v1/scans/{scan_id}", headers=owner_headers)
        assert scan_response.status_code == 200
        scan_body = scan_response.json()
        assert scan_body["assets_discovered"] == 1
        assert scan_body["assets_failed"] == 0
        assert scan_body["targets_resolved"] == 1
        assert scan_body["targets_unresolved"] == 0
        assert scan_body["targets_assessed"] == 1
        assert scan_body["checks_completed"] == 3
        assert scan_body["checks_failed"] == 0
        assert scan_body["checks_skipped"] == 0
        assert scan_body["coverage_percent"] == 75
        assert scan_body["resolution_percent"] == 100
        assert scan_body["assessment_percent"] == 100
        assert scan_body["partial_reason"] is None
        assert scan_body["discovery_metadata"]["sources"]["certificate_transparency"] == "completed"

        response = client.get(f"/api/v1/scans/{scan_id}/results", headers=owner_headers)
        assert response.status_code == 200
        assert response.json() == [
            {
                "id": response.json()[0]["id"],
                "project_id": response.json()[0]["project_id"],
                "scan_id": scan_id,
                "asset_id": None,
                "hostname": "api.example.org",
                "ip_addresses": ["93.184.216.34"],
                "source": "certificate_transparency",
                "discovery_status": "active",
                "scan_status": "completed",
                "risk_level": "medium",
                "checks": {"http": "completed", "tls": "completed", "ports": "completed"},
                "http_observations": [{"url": "https://api.example.org", "status_code": 200}],
                "tls_observations": [{"status": "healthy"}],
                "port_observations": [{"port": 443, "status": "open"}],
                "header_observations": [],
                "technology_observations": [],
                "exposure_observations": [],
                "finding_observations": [{"title": "Missing CSP", "severity": "medium"}],
                "errors": [],
                "started_at": None,
                "finished_at": None,
                "created_at": response.json()[0]["created_at"],
                "updated_at": response.json()[0]["updated_at"],
            }
        ]

        forbidden_response = client.get(f"/api/v1/scans/{scan_id}/results", headers=outsider_headers)
        assert forbidden_response.status_code == 404


def test_worker_recovery_failure_survives_get_summary_repair() -> None:
    with _client() as (client, session_factory):
        headers = _register_and_login(client, "worker-recovery-reader@example.org")
        with session_factory() as db:
            owner = db.scalar(select(User).where(User.email == "worker-recovery-reader@example.org"))
            assert owner is not None
            project = Project(
                owner_id=owner.id,
                company_name="Worker Recovery Reader",
                main_domain="example.org",
                authorization_confirmed=True,
                authorization_contact="owner@example.org",
                authorization_expires_at=utc_now() + timedelta(days=30),
            )
            scan = Scan(
                project=project,
                status="running",
                scan_profile="safe",
                assets_discovered=1,
                updated_at=utc_now() - timedelta(days=1),
            )
            db.add_all([project, scan])
            db.flush()
            db.add(
                ScanAssetResult(
                    project_id=project.id,
                    scan=scan,
                    hostname=project.main_domain,
                    ip_addresses=["93.184.216.34"],
                    source="dns_resolution",
                    discovery_status="active",
                    scan_status="running",
                )
            )
            db.commit()
            scan_id = scan.id

            worker._recover_stale_scans(db)
            db.refresh(scan)
            assert scan.status == "failed"
            assert scan.assets_failed == 1
            assert scan.checks_failed == 4

        first_get = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
        second_get = client.get(f"/api/v1/scans/{scan_id}", headers=headers)

        assert first_get.status_code == 200
        assert second_get.status_code == 200
        for body in (first_get.json(), second_get.json()):
            assert body["status"] == "failed"
            assert body["assets_scanned"] == 1
            assert body["assets_failed"] == 1
            assert body["checks_failed"] == 4


def test_user_cancelled_manifest_remains_distinct_from_operational_failure() -> None:
    with _client() as (client, session_factory):
        headers = _register_and_login(client, "cancelled-reader@example.org")
        with session_factory() as db:
            owner = db.scalar(select(User).where(User.email == "cancelled-reader@example.org"))
            assert owner is not None
            project = Project(
                owner_id=owner.id,
                company_name="Cancelled Reader",
                main_domain="example.org",
                authorization_confirmed=True,
                authorization_contact="owner@example.org",
                authorization_expires_at=utc_now() + timedelta(days=30),
            )
            scan = Scan(
                project=project,
                status="running",
                scan_profile="safe",
                assets_discovered=1,
            )
            db.add_all([project, scan])
            db.flush()
            db.add(
                ScanAssetResult(
                    project_id=project.id,
                    scan=scan,
                    hostname=project.main_domain,
                    ip_addresses=["93.184.216.34"],
                    source="dns_resolution",
                    discovery_status="active",
                    scan_status="pending",
                )
            )
            db.commit()
            scan_id = scan.id

        cancelled = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=headers)
        repaired = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
        results = client.get(f"/api/v1/scans/{scan_id}/results", headers=headers)

        assert cancelled.status_code == 200
        assert repaired.status_code == 200
        assert results.status_code == 200
        for body in (cancelled.json(), repaired.json()):
            assert body["status"] == "cancelled"
            assert body["assets_failed"] == 0
            assert body["checks_failed"] == 0
            assert body["checks_skipped"] == 4
        assert results.json()[0]["scan_status"] == "cancelled"


def test_root_definitive_unresolved_survives_get_summary_repair(monkeypatch) -> None:
    with _client() as (client, session_factory):
        headers = _register_and_login(client, "root-unresolved-reader@example.org")
        with session_factory() as db:
            owner = db.scalar(select(User).where(User.email == "root-unresolved-reader@example.org"))
            assert owner is not None
            project = Project(
                owner_id=owner.id,
                company_name="Root Resolution Reader",
                main_domain="example.org",
                authorization_confirmed=True,
                authorization_contact="owner@example.org",
                authorization_expires_at=utc_now() + timedelta(days=30),
            )
            scan = Scan(project=project, status="queued", scan_profile="safe")
            db.add_all([project, scan])
            db.commit()
            scan_id = scan.id

            discovery = DiscoveryResult(
                candidates=[
                    SubdomainCandidate(
                        hostname=project.main_domain,
                        ip_addresses=["93.184.216.34"],
                        source="dns_resolution",
                        status="active",
                    )
                ],
                sources={"dns_resolution": DiscoverySourceStatus("completed", 1, 1)},
                total_candidates=1,
                truncated=False,
                aggressive_dns_enabled=False,
            )
            settings = get_settings().model_copy(
                update={"scan_concurrency": 1, "max_scan_duration_seconds": 30}
            )
            monkeypatch.setattr(orchestrator, "get_settings", lambda: settings)
            monkeypatch.setattr(orchestrator, "discover_subdomains", lambda *args, **kwargs: discovery)
            monkeypatch.setattr(
                orchestrator,
                "_scan_asset_network",
                lambda hostname, *_args, **_kwargs: (_ for _ in ()).throw(
                    orchestrator._UnresolvedTarget(
                        f"{hostname} has no current A or AAAA resolution."
                    )
                ),
            )

            orchestrator.run_project_scan(scan_id, db)
            db.refresh(scan)
            manifest = db.scalar(
                select(ScanAssetResult).where(ScanAssetResult.scan_id == scan_id)
            )
            assert manifest is not None
            assert scan.status == "partial"
            assert scan.targets_unresolved == 1
            assert scan.assets_failed == 0
            assert manifest.scan_status == "unresolved"
            assert manifest.ip_addresses == []

        new_outcome_get = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
        assert new_outcome_get.status_code == 200
        assert new_outcome_get.json()["targets_unresolved"] == 1
        assert new_outcome_get.json()["assets_failed"] == 0

        # Historical versions persisted the same definitive root outcome as
        # failed. Structured DNS evidence must still repair it as unresolved.
        with session_factory() as db:
            historical_scan = db.get(Scan, scan_id)
            historical_manifest = db.scalar(
                select(ScanAssetResult).where(ScanAssetResult.scan_id == scan_id)
            )
            assert historical_scan is not None
            assert historical_manifest is not None
            historical_manifest.scan_status = "failed"
            historical_scan.targets_unresolved = 0
            historical_scan.assets_failed = 1
            db.commit()

        first_get = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
        second_get = client.get(f"/api/v1/scans/{scan_id}", headers=headers)

        assert first_get.status_code == 200
        assert second_get.status_code == 200
        for body in (first_get.json(), second_get.json()):
            assert body["status"] == "partial"
            assert body["targets_resolved"] == 0
            assert body["targets_unresolved"] == 1
            assert body["assets_failed"] == 0
            assert body["checks_completed"] == 1
            assert body["checks_skipped"] == 3

        results = client.get(f"/api/v1/scans/{scan_id}/results", headers=headers)
        assert results.status_code == 200
        assert results.json()[0]["scan_status"] == "unresolved"
        with session_factory() as db:
            stored = db.scalar(select(ScanAssetResult).where(ScanAssetResult.scan_id == scan_id))
            assert stored.scan_status == "failed"


def test_scan_results_normalize_historical_duplicate_diagnostics_on_read() -> None:
    with _client() as (client, session_factory):
        headers = _register_and_login(client, "diagnostic-reader@example.org")
        with session_factory() as db:
            owner = db.scalar(select(User).where(User.email == "diagnostic-reader@example.org"))
            assert owner is not None
            project = Project(
                owner_id=owner.id,
                company_name="Diagnostic Reader",
                main_domain="example.org",
                authorization_confirmed=True,
                authorization_contact="owner@example.org",
                authorization_expires_at=utc_now() + timedelta(days=30),
            )
            scan = Scan(project=project, status="partial")
            db.add_all([project, scan])
            db.flush()
            common = {
                "error": "certificate verify failed: hostname mismatch",
                "kind": "tls_validation",
                "retryable": False,
                "severity": "warning",
            }
            db.add(
                ScanAssetResult(
                    project_id=project.id,
                    scan=scan,
                    hostname="www.example.org",
                    ip_addresses=["93.184.216.34"],
                    source="certificate_transparency",
                    discovery_status="active",
                    scan_status="partial",
                    errors=[
                        {
                            **common,
                            "stage": "http_endpoint",
                            "target": "https://www.example.org via 93.184.216.34",
                        },
                        {
                            **common,
                            "stage": "web_exposure_endpoint",
                            "target": "https://www.example.org/.env via 93.184.216.34",
                        },
                    ],
                )
            )
            db.commit()
            scan_id = scan.id

        response = client.get(f"/api/v1/scans/{scan_id}/results", headers=headers)

        assert response.status_code == 200
        diagnostics = response.json()[0]["errors"]
        assert len(diagnostics) == 1
        assert diagnostics[0]["occurrences"] == 2
        assert diagnostics[0]["stages"] == ["http_endpoint", "web_exposure_endpoint"]
