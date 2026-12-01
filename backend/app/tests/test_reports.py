from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
from pathlib import Path

from fastapi.testclient import TestClient
from openpyxl import load_workbook
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # noqa: F401
from app.database import Base, get_db
from app.main import app
from app.models import Asset, Finding, Project, Scan, ScanAssetResult
from app.models.mixins import utc_now
from app.reports.builder import _group_findings_for_pdf


FUTURE_AUTH_EXPIRY = (utc_now() + timedelta(days=30)).isoformat()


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
        yield TestClient(app), TestingSessionLocal
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def _auth_headers(client: TestClient) -> dict[str, str]:
    register_response = client.post(
        "/api/v1/auth/register",
        json={"email": "reports@example.org", "full_name": "Report Tester", "password": "StrongPass123!"},
    )
    assert register_response.status_code == 201
    login_response = client.post("/api/v1/auth/login", json={"email": "reports@example.org", "password": "StrongPass123!"})
    assert login_response.status_code == 200
    return {"Authorization": f"Bearer {login_response.json()['access_token']}"}


def _project_id(client: TestClient, headers: dict[str, str], company_name: str = "Report Org") -> str:
    response = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "company_name": company_name,
            "main_domain": "example.org",
            "description": "Authorized public scope",
            "scan_frequency": "manual",
            "authorization_confirmed": True,
            "authorization_contact": "owner@example.org",
            "authorization_expires_at": FUTURE_AUTH_EXPIRY,
        },
    )
    assert response.status_code == 201
    return str(response.json()["id"])


def test_pdf_remediation_groups_deduplicate_alias_observations_and_bound_evidence() -> None:
    repeated_findings = [
        {
            "severity": "low",
            "category": "Headers",
            "title": "Missing security header",
            "recommendation": "Set the header at the shared edge.",
            "asset_hostname": hostname,
            "evidence": {"sample": sample},
        }
        for hostname, sample in (
            ("a.example.org", 1),
            ("b.example.org", 2),
            ("a.example.org", 1),
            ("c.example.org", 3),
            ("d.example.org", 4),
        )
    ]
    repeated_findings.append(
        {
            "severity": "high",
            "category": "Headers",
            "title": "Missing security header",
            "recommendation": "Apply an emergency edge policy.",
            "asset_hostname": "critical.example.org",
            "evidence": {"sample": "urgent"},
        }
    )

    groups = _group_findings_for_pdf(repeated_findings)

    assert [group["severity"] for group in groups] == ["high", "low"]
    assert groups[0]["occurrences"] == 1
    assert groups[0]["affected_assets"] == ["critical.example.org"]
    assert groups[1]["occurrences"] == 5
    assert groups[1]["affected_assets"] == [
        "a.example.org",
        "b.example.org",
        "c.example.org",
        "d.example.org",
    ]
    assert groups[1]["evidence_examples"] == [
        {"sample": 1},
        {"sample": 2},
        {"sample": 3},
    ]


def test_excel_report_is_persisted_and_limited_to_selected_scan(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("app.reports.builder.REPORT_DIR", Path(tmp_path))
    with _client() as (client, session_factory):
        headers = _auth_headers(client)
        project_id = _project_id(client, headers, company_name="\x07=Report Org")

        db = session_factory()
        try:
            project = db.get(Project, project_id)
            assert project is not None
            now = utc_now()
            selected_scan = Scan(
                project=project,
                status="completed",
                scan_profile="safe",
                started_at=now - timedelta(minutes=10),
                finished_at=now - timedelta(minutes=8),
                assets_scanned=1,
                assets_discovered=2,
                targets_resolved=1,
                targets_unresolved=1,
                targets_assessed=1,
                checks_completed=5,
                checks_skipped=3,
                checks_failed=0,
                coverage_percent=62,
                resolution_percent=50,
                assessment_percent=100,
                findings_created=1,
                risk_score=80,
            )
            other_scan = Scan(
                project=project,
                status="completed",
                scan_profile="aggressive",
                started_at=now - timedelta(minutes=5),
                finished_at=now - timedelta(minutes=3),
                assets_scanned=1,
                findings_created=1,
                risk_score=20,
            )
            db.add_all([selected_scan, other_scan])
            db.flush()
            selected_asset = Asset(
                project_id=project.id,
                scan_id=selected_scan.id,
                hostname="selected.example.org",
                ip_address="93.184.216.34",
                first_seen_at=now,
                last_seen_at=now,
            )
            other_asset = Asset(
                project_id=project.id,
                scan_id=other_scan.id,
                hostname="other.example.org",
                first_seen_at=now,
                last_seen_at=now,
            )
            selected_finding = Finding(
                project_id=project.id,
                scan_id=selected_scan.id,
                asset=selected_asset,
                title="Selected scan finding",
                description="A finding from the\x0b selected scan.\ufffe",
                severity="high",
                category="Exposure",
                evidence={"endpoint": "https://selected.example.org/admin"},
                business_impact="An attacker could reach an administrative surface.",
                recommendation="Restrict the endpoint to authorized operators.",
                first_seen_at=now,
                last_seen_at=now,
            )
            other_finding = Finding(
                project_id=project.id,
                scan_id=other_scan.id,
                asset=other_asset,
                title="Other scan finding",
                description="A finding from a different scan.",
                severity="low",
                category="Headers",
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add_all([selected_asset, other_asset, selected_finding, other_finding])
            db.commit()
            selected_scan_id = selected_scan.id
            other_scan_id = other_scan.id
        finally:
            db.close()

        response = client.post(
            f"/api/v1/projects/{project_id}/reports/excel",
            headers=headers,
            json={"scan_id": selected_scan_id},
        )

        assert response.status_code == 201
        body = response.json()
        assert body["scan_id"] == selected_scan_id
        assert body["scan_profile"] == "safe"
        assert body["scan_date"] is not None

        workbook = load_workbook(body["file_path"])
        assert workbook["Summary"]["B1"].value == "'=Report Org"
        assert workbook["Summary"]["B1"].data_type == "s"
        assert workbook["Summary"]["B3"].value == selected_scan_id
        assert workbook["Summary"]["B4"].value == "safe"
        summary_metrics = {
            row[0]: row[1]
            for row in workbook["Summary"].iter_rows(min_row=1, values_only=True)
        }
        assert summary_metrics["Candidate Hostnames Collected"] == 2
        assert summary_metrics["Candidate Outcomes Recorded"] == 1
        assert summary_metrics["Targets Resolved"] == 1
        assert summary_metrics["Targets Unresolved"] == 1
        assert summary_metrics["Targets Assessed"] == 1
        assert summary_metrics["Resolution Percent"] == 50
        assert summary_metrics["Assessment Percent"] == 100
        assert summary_metrics["Candidate Outcome Coverage Percent"] == 50
        assert summary_metrics["Check Execution Percent"] == 62
        assert summary_metrics["Checks Skipped"] == 3
        assert workbook["Scan Metadata"].max_row == 2
        assert workbook["Scan Metadata"]["A2"].value == selected_scan_id

        asset_hostnames = [row[0] for row in workbook["Assets"].iter_rows(min_row=2, values_only=True)]
        finding_titles = [row[2] for row in workbook["Findings"].iter_rows(min_row=2, values_only=True)]
        assert asset_hostnames == ["selected.example.org"]
        assert finding_titles == ["Selected scan finding"]
        assert workbook["Findings"]["F2"].value == "selected.example.org"
        assert workbook["Findings"]["G2"].value == "93.184.216.34"
        assert workbook["Findings"]["H2"].value == "A finding from the selected scan."
        assert '"endpoint": "https://selected.example.org/admin"' in workbook["Findings"]["I2"].value
        assert workbook["Findings"]["J2"].value == "An attacker could reach an administrative surface."
        assert workbook["Findings"]["K2"].value == "Restrict the endpoint to authorized operators."
        assert "other.example.org" not in asset_hostnames
        assert "Other scan finding" not in finding_titles
        assert other_scan_id != selected_scan_id


def test_report_creation_rejects_scan_from_another_project(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("app.reports.builder.REPORT_DIR", Path(tmp_path))
    with _client() as (client, session_factory):
        headers = _auth_headers(client)
        project_id = _project_id(client, headers, company_name="Primary Org")
        other_project_id = _project_id(client, headers, company_name="Other Org")

        db = session_factory()
        try:
            other_project = db.get(Project, other_project_id)
            assert other_project is not None
            other_scan = Scan(project=other_project, status="completed", scan_profile="safe")
            db.add(other_scan)
            db.commit()
            other_scan_id = other_scan.id
        finally:
            db.close()

        response = client.post(
            f"/api/v1/projects/{project_id}/reports/pdf",
            headers=headers,
            json={"scan_id": other_scan_id},
        )

        assert response.status_code == 404


def test_historical_report_uses_immutable_manifest_after_canonical_rows_move(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("app.reports.builder.REPORT_DIR", Path(tmp_path))
    monkeypatch.setattr("app.routes.reports.REPORT_DIR", Path(tmp_path))
    with _client() as (client, session_factory):
        headers = _auth_headers(client)
        project_id = _project_id(client, headers)

        db = session_factory()
        try:
            project = db.get(Project, project_id)
            assert project is not None
            now = utc_now()
            historical = Scan(
                project=project,
                status="completed",
                scan_profile="safe",
                started_at=now - timedelta(hours=2),
                finished_at=now - timedelta(hours=1, minutes=55),
                heartbeat_at=now - timedelta(hours=1, minutes=56),
                assets_discovered=99,
                assets_scanned=99,
                targets_resolved=90,
                targets_unresolved=9,
                targets_assessed=89,
                checks_completed=5,
                checks_skipped=0,
                checks_failed=0,
                findings_created=99,
                coverage_percent=100,
                resolution_percent=100,
                assessment_percent=100,
                risk_score=80,
                discovery_metadata={
                    "sources": {
                        "crtsh": {
                            "status": "completed",
                            "count": 38,
                            "duration_ms": 10500,
                            "attempts": 2,
                            "error_type": None,
                            "error": None,
                        },
                        "rapiddns": {
                            "status": "failed",
                            "count": 0,
                            "duration_ms": 10485,
                            "attempts": 2,
                            "error_type": "timeout",
                            "error": "The read operation timed out",
                        },
                    }
                },
            )
            latest = Scan(project=project, status="completed", scan_profile="safe", started_at=now - timedelta(minutes=10), finished_at=now)
            db.add_all([historical, latest])
            db.flush()
            canonical_asset = Asset(
                project=project,
                scan=latest,
                hostname="api.example.org",
                first_seen_at=now - timedelta(days=1),
                last_seen_at=now,
            )
            canonical_finding = Finding(
                project=project,
                scan=latest,
                asset=canonical_asset,
                title="Canonical row now belongs to latest scan",
                description="Current-state row.",
                severity="low",
                category="Current State",
                first_seen_at=now,
                last_seen_at=now,
            )
            manifest = ScanAssetResult(
                project_id=project.id,
                scan_id=historical.id,
                hostname="api.example.org",
                ip_addresses=["93.184.216.34"],
                source="certificate_transparency",
                discovery_status="active",
                scan_status="completed",
                risk_level="high",
                checks={"http": {"status": "completed"}},
                started_at=historical.started_at,
                finished_at=historical.finished_at,
                http_observations=[
                    {
                        "ip_address": "93.184.216.34",
                        "requested_url": "https://api.example.org",
                        "url": "https://api.example.org/login",
                        "status_code": None,
                        "tls_verified": False,
                        "response_time_ms": 42,
                        "content_length": 0,
                        "redirect_chain": [],
                        "error": "The read operation timed out",
                        "error_type": "network_timeout",
                        "attempts": 2,
                        "policy_event": "retry_exhausted",
                    }
                ],
                tls_observations=[
                    {
                        "ip_address": "93.184.216.34",
                        "port": 443,
                        "issuer": "Let's Encrypt",
                        "subject_common_name": "api.example.org",
                        "valid_until": (now + timedelta(days=30)).isoformat(),
                        "days_until_expiry": 30,
                        "status": "valid",
                        "tls_version": "TLSv1.3",
                        "cipher": "TLS_AES_256_GCM_SHA384",
                        "certificate_verified": True,
                        "error": None,
                        "subject_alt_names": ["api.example.org", "www.example.org"],
                        "valid_from": (now - timedelta(days=60)).isoformat(),
                        "verification_error": None,
                        "certificate_fingerprint_sha256": "AA:BB:CC:DD",
                        "certificate_serial_number": "1234567890",
                        "certificate_signature_algorithm": "sha256WithRSAEncryption",
                        "public_key_algorithm": "RSA",
                        "public_key_size": 2048,
                    }
                ],
                port_observations=[
                    {
                        "ip_address": "93.184.216.34",
                        "port": 443,
                        "protocol": "tcp",
                        "status": "open",
                        "service_guess": "https",
                        "banner": None,
                        "error": None,
                    },
                    {
                        "ip_address": "93.184.216.34",
                        "port": 8080,
                        "protocol": "tcp",
                        "status": "closed",
                        "service_guess": "http-alt",
                        "banner": None,
                        "error": None,
                    },
                ],
                exposure_observations=[
                    {
                        "ip_address": "93.184.216.34",
                        "requested_url": "https://api.example.org/.env",
                        "url": "https://api.example.org/.env",
                        "path": "/.env",
                        "status_code": 404,
                        "wire_requests": 2,
                        "content_type": "text/html",
                        "content_length": 128,
                        "tls_verified": True,
                        "response_time_ms": 35,
                        "redirect_chain": [],
                        "error": None,
                    }
                ],
                finding_observations=[
                    {
                        "title": "Historical critical exposure",
                        "description": "Preserved historical evidence.",
                        "severity": "critical",
                        "category": "Secret Exposure",
                        "status": "open",
                        "evidence": {"path": "/.env", "status_code": 200, "ip_address": "93.184.216.34"},
                        "business_impact": "A secret could be disclosed to an unauthenticated user.",
                        "recommendation": "Rotate the exposed credential.",
                        "sla_due_at": (now + timedelta(days=7)).isoformat(),
                        "last_seen_at": historical.finished_at.isoformat(),
                    }
                ],
                errors=[
                    {
                        "stage": "http",
                        "kind": "network_timeout",
                        "severity": "warning",
                        "retryable": True,
                        "target": "https://api.example.org",
                        "error_type": "network_timeout",
                        "attempts": 2,
                        "error": "The read operation timed out",
                    },
                    {
                        "stage": "http_endpoint",
                        "kind": "tls_validation",
                        "severity": "warning",
                        "target": "https://api.example.org/health via 93.184.216.34",
                        "error": "Hostname mismatch",
                    },
                    {
                        "stage": "tls_observation",
                        "kind": "tls_validation",
                        "severity": "warning",
                        "target": "api.example.org:443 via 93.184.216.34",
                        "error": "Hostname mismatch",
                    },
                ],
            )
            db.add_all([canonical_asset, canonical_finding, manifest])
            db.commit()
            historical_id = historical.id
        finally:
            db.close()

        response = client.post(
            f"/api/v1/projects/{project_id}/reports/excel",
            headers=headers,
            json={"scan_id": historical_id},
        )

        assert response.status_code == 201
        workbook = load_workbook(response.json()["file_path"])
        summary_metrics = dict(workbook["Summary"].values)
        assert summary_metrics["Candidate Hostnames Collected"] == 1
        assert summary_metrics["Candidate Outcomes Recorded"] == 1
        assert summary_metrics["Targets Resolved"] == 1
        assert summary_metrics["Targets Unresolved"] == 0
        assert summary_metrics["Targets Assessed"] == 1
        assert summary_metrics["Checks Completed"] == 1
        assert summary_metrics["Check Execution Percent"] == 25
        assert summary_metrics["Check Stages Planned"] == 4
        assert summary_metrics["Scan Risk Score"] > 80
        assert workbook["Scan Metadata"]["P2"].value == 1
        with session_factory() as db:
            assert db.get(Scan, historical_id).assets_discovered == 99
        assert [row[0] for row in workbook["Assets"].iter_rows(min_row=2, values_only=True)] == ["api.example.org"]
        assert [row[2] for row in workbook["Findings"].iter_rows(min_row=2, values_only=True)] == [
            "Historical critical exposure"
        ]
        assert workbook["Findings"]["F2"].value == "api.example.org"
        assert workbook["Findings"]["G2"].value == "93.184.216.34"
        assert workbook["Findings"]["H2"].value == "Preserved historical evidence."
        assert '"path": "/.env"' in workbook["Findings"]["I2"].value
        assert workbook["Findings"]["J2"].value == "A secret could be disclosed to an unauthenticated user."
        assert workbook["Findings"]["K2"].value == "Rotate the exposed credential."
        assert workbook["Findings"]["Q2"].value == "93.184.216.34"
        assert workbook["HTTP Endpoints"]["B2"].value == "api.example.org"
        assert workbook["HTTP Endpoints"]["C2"].value == "93.184.216.34"
        assert workbook["HTTP Endpoints"]["D2"].value == "https://api.example.org"
        assert [cell.value for cell in workbook["HTTP Endpoints"][1][11:14]] == [
            "Error Type",
            "Attempts",
            "Policy Event",
        ]
        assert [cell.value for cell in workbook["HTTP Endpoints"][2][11:14]] == [
            "network_timeout",
            2,
            "retry_exhausted",
        ]
        assert workbook["HTTP Endpoints"]["O2"].value == "93.184.216.34"
        assert [row[3] for row in workbook["Port Results"].iter_rows(min_row=2, values_only=True)] == [443, 8080]
        assert [row[3] for row in workbook["Open Ports"].iter_rows(min_row=2, values_only=True)] == [443]
        assert [row[9] for row in workbook["Port Results"].iter_rows(min_row=2, values_only=True)] == [
            "93.184.216.34",
            "93.184.216.34",
        ]
        assert workbook["Exposure Checks"]["F2"].value == "/.env"
        assert workbook["Exposure Checks"]["Q2"].value == "93.184.216.34"
        assert workbook["Exposure Checks"]["R1"].value == "Wire Request Attempts"
        assert workbook["Exposure Checks"]["R2"].value == 2

        assert [cell.value for cell in workbook["SSL TLS"][1][16:21]] == [
            "Fingerprint SHA256",
            "Serial Number",
            "Signature Algorithm",
            "Public Key Algorithm",
            "Public Key Bits",
        ]
        assert [cell.value for cell in workbook["SSL TLS"][2][16:21]] == [
            "AA:BB:CC:DD",
            "1234567890",
            "sha256WithRSAEncryption",
            "RSA",
            2048,
        ]
        assert "api.example.org" in workbook["SSL TLS"]["N2"].value
        assert workbook["SSL TLS"]["V2"].value == "93.184.216.34"

        assert [cell.value for cell in workbook["Diagnostics"][1]] == [
            "Hostname",
            "Stage",
            "Kind",
            "Severity",
            "Retryable",
            "Target",
            "Error Type",
            "Attempts",
            "Policy Event",
            "Message",
            "Occurrences",
            "Stages",
            "Sample Targets",
        ]
        assert [cell.value for cell in workbook["Diagnostics"][2][:10]] == [
            "api.example.org",
            "http",
            "network_timeout",
            "warning",
            True,
            "https://api.example.org",
            "network_timeout",
            2,
            None,
            "The read operation timed out",
        ]
        diagnostics_sheet = workbook["Diagnostics"]
        assert diagnostics_sheet.max_row == 3
        assert diagnostics_sheet["K2"].value == 1
        assert json.loads(diagnostics_sheet["L2"].value) == ["http"]
        assert json.loads(diagnostics_sheet["M2"].value) == ["https://api.example.org"]
        assert diagnostics_sheet["K3"].value == 2
        assert json.loads(diagnostics_sheet["L3"].value) == ["http_endpoint", "tls_observation"]
        assert json.loads(diagnostics_sheet["M3"].value) == [
            "https://api.example.org/health via 93.184.216.34",
            "api.example.org:443 via 93.184.216.34",
        ]

        discovery_rows = list(workbook["Discovery Sources"].iter_rows(min_row=2, values_only=True))
        assert discovery_rows == [
            ("crtsh", "completed", 38, 10500, 2, None, None),
            ("rapiddns", "failed", 0, 10485, 2, "timeout", "The read operation timed out"),
        ]

        date_cells = [
            workbook["Summary"]["B5"],
            workbook["Summary"]["B22"],
            workbook["Assets"]["G2"],
            workbook["Assets"]["H2"],
            workbook["Findings"]["O2"],
            workbook["Findings"]["P2"],
            workbook["SSL TLS"]["G2"],
            workbook["SSL TLS"]["O2"],
            workbook["Scan Metadata"]["C2"],
            workbook["Scan Metadata"]["D2"],
            workbook["Scan Metadata"]["F2"],
        ]
        assert all(isinstance(cell.value, datetime) for cell in date_cells)
        assert all(cell.number_format == "yyyy-mm-dd hh:mm:ss" for cell in date_cells)

        pdf_response = client.post(
            f"/api/v1/projects/{project_id}/reports/pdf",
            headers=headers,
            json={"scan_id": historical_id},
        )
        assert pdf_response.status_code == 201
        pdf_path = Path(pdf_response.json()["file_path"])
        assert pdf_path.exists()
        assert pdf_path.stat().st_size > 0
