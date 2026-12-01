from datetime import timedelta
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.main import create_app
from app.models.mixins import utc_now
from app.scanner import orchestrator, worker
from app.scanner.http_probe import HttpProbeResult
from app.scanner.ports import PortCheckResult
from app.scanner.ssl_checker import SslCheckResult
from app.scanner.subdomains import DiscoveryResult, DiscoverySourceStatus, SubdomainCandidate
from app.scanner.web_exposure import WebExposureProbeResult


@pytest.fixture
def client(monkeypatch, tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    settings = get_settings().model_copy(update={"inline_scan_runner": False, "scan_concurrency": 1})
    monkeypatch.setattr("app.routes.scans.get_settings", lambda: settings)
    monkeypatch.setattr(worker, "SessionLocal", sessions)
    monkeypatch.setattr(orchestrator, "get_settings", lambda: settings)
    monkeypatch.setattr("app.reports.builder.REPORT_DIR", tmp_path)
    monkeypatch.setattr("app.routes.reports.REPORT_DIR", tmp_path)

    def session_dependency():
        with sessions() as db:
            yield db

    app = create_app()
    app.dependency_overrides[get_db] = session_dependency
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        engine.dispose()


def _login(client: TestClient, name: str) -> dict[str, str]:
    credentials = {"email": f"{name}@example.org", "password": "StrongPass123!"}
    register = client.post("/api/v1/auth/register", json={**credentials, "full_name": name})
    assert register.status_code == 201
    login = client.post("/api/v1/auth/login", json=credentials)
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def _queue_aggressive(client: TestClient, headers: dict[str, str]) -> tuple[str, str]:
    project = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "company_name": "Lifecycle Test",
            "main_domain": "example.org",
            "authorization_confirmed": True,
            "authorization_contact": "owner@example.org",
            "authorization_expires_at": (utc_now() + timedelta(days=30)).isoformat(),
            "max_scan_profile": "aggressive",
        },
    )
    assert project.status_code == 201
    project_id = project.json()["id"]
    queued = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"scan_profile": "aggressive"},
    )
    assert queued.status_code == 202
    assert queued.json()["status"] == "queued"
    return project_id, queued.json()["id"]


def test_aggressive_worker_persists_terminal_evidence_and_owner_exports(client, monkeypatch) -> None:
    domain, address = "example.org", "192.0.2.10"
    endpoint = f"https://{domain}"
    discovery = Mock(
        return_value=DiscoveryResult(
            candidates=[SubdomainCandidate(domain, [address], "dns_resolution", "active")],
            sources={"dns_resolution": DiscoverySourceStatus("completed", 1, 1)},
            total_candidates=1,
            truncated=False,
            aggressive_dns_enabled=True,
        )
    )
    checks = {
        stage: {"status": "completed", "planned": 1, "completed": 1}
        for stage in ("dns", "ports", "http", "tls", "web_exposure")
    }
    certificate = SslCheckResult(
        issuer="CN=Synthetic CA",
        subject_common_name=domain,
        subject_alt_names=[domain],
        valid_from=utc_now() - timedelta(days=1),
        valid_until=utc_now() + timedelta(days=90),
        days_until_expiry=90,
        expired=False,
        self_signed=False,
        status="healthy",
        certificate_verified=True,
    )
    network = Mock(
        return_value=orchestrator.AssetNetworkResult(
            hostname=domain,
            resolved_ips=[address],
            assessed_ips=[address],
            http_results=[HttpProbeResult(url=endpoint, status_code=200, headers={}, body_preview="", ip_address=address)],
            ssl_result=certificate,
            port_results=[PortCheckResult(443, "tcp", "open", "https", ip_address=address)],
            exposure_results=[
                WebExposureProbeResult(
                    url=f"{endpoint}/fixture",
                    path="/fixture",
                    status_code=404,
                    headers={},
                    body_preview="",
                    ip_address=address,
                )
            ],
            checks=checks,
            errors=[],
        )
    )
    monkeypatch.setattr(orchestrator, "discover_subdomains", discovery)
    monkeypatch.setattr(orchestrator, "_scan_asset_network", network)
    owner = _login(client, "owner")
    outsider = _login(client, "outsider")
    project_id, scan_id = _queue_aggressive(client, owner)

    worker.run_scan_worker(once=True)
    worker.run_scan_worker(once=True)

    discovery.assert_called_once()
    assert discovery.call_args.kwargs["aggressive_dns"] is True
    network.assert_called_once()
    assert network.call_args.args[2].name == "aggressive"
    detail = client.get(f"/api/v1/scans/{scan_id}", headers=owner)
    assert detail.status_code == 200
    summary = detail.json()
    assert summary["status"] == "completed"
    assert summary["attempt_count"] == 1
    assert summary["targets_assessed"] == 1
    assert summary["checks_completed"] == 5
    assert summary["checks_failed"] == summary["checks_skipped"] == 0
    assert summary["coverage_percent"] == 100
    assert summary["finished_at"] is not None

    results_url = f"/api/v1/scans/{scan_id}/results"
    results = client.get(results_url, headers=owner)
    assert results.status_code == 200
    (result,) = results.json()
    assert result["hostname"] == domain
    assert result["scan_status"] == "completed"
    assert set(result["checks"]) == set(checks)
    (exposure,) = result["exposure_observations"]
    assert exposure["status_code"] == 404
    assert exposure["ip_address"] == address
    assert client.get(results_url, headers=outsider).status_code == 404

    for report_type, signature in (("pdf", b"%PDF-"), ("excel", b"PK\x03\x04")):
        report_url = f"/api/v1/projects/{project_id}/reports/{report_type}"
        report = client.post(report_url, headers=owner, json={"scan_id": scan_id})
        assert report.status_code == 201
        assert report.json()["scan_id"] == scan_id
        download_url = f"/api/v1/reports/{report.json()['id']}/download"
        download = client.get(download_url, headers=owner)
        assert download.status_code == 200
        assert download.content.startswith(signature)
        assert client.get(download_url, headers=outsider).status_code == 404


def test_worker_revalidates_aggressive_authorization_after_queueing(client, monkeypatch) -> None:
    discovery = Mock(side_effect=AssertionError("discovery must be skipped"))
    network = Mock(side_effect=AssertionError("network must be skipped"))
    monkeypatch.setattr(orchestrator, "discover_subdomains", discovery)
    monkeypatch.setattr(orchestrator, "_scan_asset_network", network)
    owner = _login(client, "owner")
    project_id, scan_id = _queue_aggressive(client, owner)

    scope_change = client.patch(
        f"/api/v1/projects/{project_id}",
        headers=owner,
        json={"max_scan_profile": "safe"},
    )
    assert scope_change.status_code == 200
    worker.run_scan_worker(once=True)

    discovery.assert_not_called()
    network.assert_not_called()
    detail = client.get(f"/api/v1/scans/{scan_id}", headers=owner)
    assert detail.status_code == 200
    assert detail.json()["status"] == "failed"
    assert detail.json()["error_message"] == "Project authorization no longer permits aggressive scanning."
    assert detail.json()["attempt_count"] == 1
    assert client.get(f"/api/v1/scans/{scan_id}/results", headers=owner).json() == []
