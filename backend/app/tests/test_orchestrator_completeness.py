from dataclasses import replace
from datetime import timedelta

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # noqa: F401
from app.config import get_settings
from app.database import Base
from app.models import Asset, Change, Finding, Notification, Project, Scan, ScanAssetResult, SslResult, User
from app.models.mixins import utc_now
from app.scanner import orchestrator
from app.scanner.http_probe import HttpProbeResult
from app.scanner.dns import DnsResolutionTimeout, PublicDnsResolution
from app.scanner.orchestrator import AssetNetworkResult
from app.scanner.ports import PortCheckResult
from app.scanner.ssl_checker import SslCheckResult
from app.scanner.subdomains import DiscoveryResult, DiscoverySourceStatus, SubdomainCandidate
from app.scanner.web_exposure import WebExposureProbeResult


def _session() -> Session:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    return factory()


def _project_and_scan(db: Session, *, domain: str = "example.org") -> tuple[Project, Scan]:
    now = utc_now()
    user = User(email=f"owner-{domain}@example.org", full_name="Scan Owner", hashed_password="hash")
    project = Project(
        owner=user,
        company_name="Completeness Org",
        main_domain=domain,
        authorization_confirmed=True,
        authorization_contact="security@example.org",
        authorization_expires_at=now + timedelta(days=30),
        max_scan_profile="aggressive",
    )
    scan = Scan(project=project, status="queued", scan_profile="safe")
    db.add_all([user, project, scan])
    db.commit()
    return project, scan


def _discovery(domain: str, *, source_failed: bool = False) -> DiscoveryResult:
    source_status = "failed" if source_failed else "completed"
    return DiscoveryResult(
        candidates=[
            SubdomainCandidate(
                hostname=domain,
                ip_addresses=["93.184.216.34"],
                source="passive_seed_dns",
                status="active",
            )
        ],
        sources={
            "crtsh": DiscoverySourceStatus(source_status, 0, 1, "provider unavailable" if source_failed else None),
            "certspotter": DiscoverySourceStatus("completed", 0, 1),
            "hostsearch": DiscoverySourceStatus("completed", 0, 1),
            "rapiddns": DiscoverySourceStatus("completed", 0, 1),
            "dns_resolution": DiscoverySourceStatus("completed", 1, 1),
        },
        total_candidates=1,
        truncated=False,
        aggressive_dns_enabled=False,
    )


def _healthy_tls() -> SslCheckResult:
    return SslCheckResult(
        issuer="CN=Trusted CA",
        subject_common_name="example.org",
        subject_alt_names=["example.org"],
        valid_from=utc_now() - timedelta(days=10),
        valid_until=utc_now() + timedelta(days=90),
        days_until_expiry=90,
        expired=False,
        self_signed=False,
        status="healthy",
        tls_version="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        certificate_verified=True,
    )


def _network_result(domain: str, *, failed_http: bool = False, open_port: int | None = None) -> AssetNetworkResult:
    ports = []
    if open_port is not None:
        ports.append(PortCheckResult(open_port, "tcp", "open", "node-dev"))
    checks = {
        "dns": {"status": "completed", "planned": 1, "completed": 1},
        "ports": {"status": "completed", "planned": len(ports), "completed": len(ports)},
        "http": {
            "status": "failed" if failed_http else "completed",
            "planned": 1,
            "completed": 0 if failed_http else 1,
            **({"error": "probe crashed"} if failed_http else {}),
        },
        "tls": {"status": "completed", "planned": 1, "completed": 1},
    }
    return AssetNetworkResult(
        hostname=domain,
        resolved_ips=["93.184.216.34"],
        http_results=[],
        ssl_result=_healthy_tls(),
        port_results=ports,
        exposure_results=[],
        checks=checks,
        errors=[{"stage": "http", "error": "probe crashed"}] if failed_http else [],
    )


def _patch_scan(monkeypatch, domain: str, network: AssetNetworkResult, *, source_failed: bool = False) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_concurrency": 1,
            "max_scan_duration_seconds": 30,
            "default_ports": [3000],
        }
    )
    monkeypatch.setattr(orchestrator, "get_settings", lambda: settings)
    monkeypatch.setattr(orchestrator, "discover_subdomains", lambda *args, **kwargs: _discovery(domain, source_failed=source_failed))
    monkeypatch.setattr(orchestrator, "_scan_asset_network", lambda *args, **kwargs: network)


def test_partial_module_failure_preserves_successful_results(monkeypatch) -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        _patch_scan(monkeypatch, project.main_domain, _network_result(project.main_domain, failed_http=True, open_port=3000))

        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        manifest = db.scalar(select(ScanAssetResult).where(ScanAssetResult.scan_id == scan.id))
        assert manifest is not None
        assert scan.status == "partial"
        assert scan.coverage_percent == 75
        assert scan.checks_completed == 3
        assert scan.checks_failed == 1
        assert manifest.scan_status == "partial"
        assert manifest.port_observations[0]["port"] == 3000
        assert [finding["title"] for finding in manifest.finding_observations] == ["Development port exposed"]
        assert manifest.errors == [{"stage": "http", "error": "probe crashed"}]
    finally:
        db.close()


def test_rescan_does_not_change_previous_scan_manifest_and_executes_once(monkeypatch) -> None:
    db = _session()
    try:
        project, first_scan = _project_and_scan(db)
        _patch_scan(monkeypatch, project.main_domain, _network_result(project.main_domain, open_port=3000))
        orchestrator.run_project_scan(first_scan.id, db)

        first_manifest = db.scalar(select(ScanAssetResult).where(ScanAssetResult.scan_id == first_scan.id))
        assert first_manifest is not None
        first_snapshot = list(first_manifest.finding_observations)

        second_scan = Scan(project_id=project.id, status="queued", scan_profile="safe")
        db.add(second_scan)
        db.commit()
        orchestrator.run_project_scan(second_scan.id, db)
        orchestrator.run_project_scan(second_scan.id, db)  # Terminal scans are idempotent.

        db.refresh(first_manifest)
        assert first_manifest.finding_observations == first_snapshot
        assert db.scalar(select(func.count()).select_from(ScanAssetResult).where(ScanAssetResult.scan_id == first_scan.id)) == 1
        assert db.scalar(select(func.count()).select_from(ScanAssetResult).where(ScanAssetResult.scan_id == second_scan.id)) == 1
        assert db.scalar(select(func.count()).select_from(SslResult).where(SslResult.scan_id == second_scan.id)) == 1
        assert db.scalar(
            select(func.count()).select_from(Notification).where(
                Notification.notification_type == "scan_completed",
                Notification.project_id == project.id,
            )
        ) == 2

        canonical_findings = list(db.scalars(select(Finding).where(Finding.project_id == project.id)))
        assert len(canonical_findings) == 1
        assert canonical_findings[0].scan_id == second_scan.id
    finally:
        db.close()


def test_incomplete_discovery_does_not_deactivate_unseen_asset(monkeypatch) -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        now = utc_now()
        old_asset = Asset(
            project_id=project.id,
            hostname="legacy.example.org",
            status="active",
            first_seen_at=now - timedelta(days=30),
            last_seen_at=now - timedelta(days=1),
        )
        db.add(old_asset)
        db.commit()
        _patch_scan(monkeypatch, project.main_domain, _network_result(project.main_domain), source_failed=True)

        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        db.refresh(old_asset)
        assert scan.status == "partial"
        assert "Discovery sources failed" in (scan.partial_reason or "")
        assert old_asset.status == "active"
    finally:
        db.close()


def test_unresolved_candidate_is_recorded_as_skipped_not_completed(monkeypatch) -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        network = _network_result(project.main_domain)
        settings = get_settings().model_copy(update={"scan_concurrency": 1, "max_scan_duration_seconds": 30})
        base_discovery = _discovery(project.main_domain)
        discovery = DiscoveryResult(
            candidates=[
                *base_discovery.candidates,
                SubdomainCandidate(
                    hostname=f"ghost.{project.main_domain}",
                    ip_addresses=[],
                    source="aggressive_dns",
                    status="unknown",
                ),
            ],
            sources={
                **base_discovery.sources,
                "dns_resolution": DiscoverySourceStatus("completed", 1, 1),
            },
            total_candidates=2,
            truncated=False,
            aggressive_dns_enabled=False,
        )

        monkeypatch.setattr(orchestrator, "get_settings", lambda: settings)
        monkeypatch.setattr(orchestrator, "discover_subdomains", lambda *args, **kwargs: discovery)

        def scan_target(hostname: str, *_args, **_kwargs):
            if hostname.startswith("ghost."):
                raise orchestrator._UnresolvedTarget(f"{hostname} has no current A or AAAA resolution.")
            return network

        monkeypatch.setattr(orchestrator, "_scan_asset_network", scan_target)

        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        unresolved = db.scalar(
            select(ScanAssetResult).where(
                ScanAssetResult.scan_id == scan.id,
                ScanAssetResult.hostname == f"ghost.{project.main_domain}",
            )
        )
        assert unresolved is not None
        assert scan.status == "completed"
        assert scan.assets_discovered == 2
        assert scan.assets_scanned == 2
        assert scan.targets_resolved == 1
        assert scan.targets_unresolved == 1
        assert scan.targets_assessed == 1
        assert scan.checks_completed == 5
        assert scan.checks_skipped == 3
        assert scan.checks_failed == 0
        assert scan.coverage_percent == 62
        assert scan.resolution_percent == 50
        assert scan.assessment_percent == 100
        assert unresolved.scan_status == "unresolved"
        assert unresolved.checks["dns"]["status"] == "completed"
        assert unresolved.checks["http"]["status"] == "skipped"
        assert unresolved.errors == [
            {
                "stage": "dns",
                "error": f"ghost.{project.main_domain} has no current A or AAAA resolution.",
                "kind": "target_unresolved",
                "retryable": False,
                "severity": "info",
                "error_type": "target_unresolved",
            }
        ]
    finally:
        db.close()


def test_diagnostic_adds_queryable_taxonomy_without_removing_legacy_fields() -> None:
    diagnostic = orchestrator._diagnostic(
        "http_endpoint",
        "ReadTimeout: endpoint timed out",
        target="https://example.org",
        error_type="network_timeout",
        attempts=2,
    )

    assert diagnostic == {
        "stage": "http_endpoint",
        "error": "ReadTimeout: endpoint timed out",
        "kind": "network_timeout",
        "retryable": True,
        "severity": "warning",
        "target": "https://example.org",
        "error_type": "network_timeout",
        "attempts": 2,
    }


def test_http_observation_persists_retry_and_policy_metadata() -> None:
    result = HttpProbeResult(
        url="https://example.org/login",
        requested_url="https://example.org",
        status_code=302,
        headers={"Content-Type": "text/html", "Set-Cookie": "secret=value"},
        body_preview="",
        redirect_chain=["https://accounts.example.net/login"],
        response_time_ms=47,
        content_length=0,
        tls_verified=True,
        error=None,
        error_type="out_of_scope_redirect",
        attempts=2,
        policy_event="cross_host_redirect_not_followed",
    )

    observation = orchestrator._http_observation(result)

    assert observation["error_type"] == "out_of_scope_redirect"
    assert observation["attempts"] == 2
    assert observation["policy_event"] == "cross_host_redirect_not_followed"
    assert observation["requested_url"] == "https://example.org"
    assert observation["redirect_chain"] == ["https://accounts.example.net/login"]
    assert observation["headers"]["Set-Cookie"] == "<redacted>"


def test_terminal_manifest_diagnostics_distinguish_unresolved_and_policy_blocked() -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        unresolved = ScanAssetResult(
            project_id=project.id,
            scan_id=scan.id,
            hostname=f"ghost.{project.main_domain}",
            ip_addresses=[],
            source="aggressive_dns",
            discovery_status="unknown",
        )
        blocked = ScanAssetResult(
            project_id=project.id,
            scan_id=scan.id,
            hostname=f"internal.{project.main_domain}",
            ip_addresses=["127.0.0.1"],
            source="passive_seed_dns",
            discovery_status="active",
        )
        db.add_all([unresolved, blocked])
        db.flush()

        unresolved_reason = f"{unresolved.hostname} has no current A or AAAA resolution."
        blocked_reason = f"{blocked.hostname} resolved outside allowed public scope: 127.0.0.1."
        orchestrator._mark_manifest_terminal(
            db,
            scan,
            unresolved.hostname,
            "unresolved",
            unresolved_reason,
            expected_checks=5,
            completed=True,
        )
        orchestrator._mark_manifest_terminal(
            db,
            scan,
            blocked.hostname,
            "blocked",
            blocked_reason,
            expected_checks=5,
            completed=True,
        )

        assert unresolved.scan_status == "unresolved"
        assert unresolved.checks["dns"]["status"] == "completed"
        assert unresolved.checks["web_exposure"]["status"] == "skipped"
        assert unresolved.errors == [
            {
                "stage": "dns",
                "error": unresolved_reason,
                "kind": "target_unresolved",
                "retryable": False,
                "severity": "info",
                "error_type": "target_unresolved",
            }
        ]

        assert blocked.scan_status == "blocked"
        assert blocked.checks["dns"]["status"] == "completed"
        assert blocked.checks["web_exposure"]["status"] == "skipped"
        assert blocked.errors == [
            {
                "stage": "dns",
                "error": blocked_reason,
                "kind": "policy_event",
                "retryable": False,
                "severity": "info",
                "policy_event": "target_resolution_blocked",
            }
        ]
    finally:
        db.close()


def test_shared_ip_port_scan_cache_reuses_one_result(monkeypatch) -> None:
    calls: list[str] = []

    def fake_scan(ip_address: str, *_args, **_kwargs):
        calls.append(ip_address)
        return [PortCheckResult(443, "tcp", "open", "https")]

    monkeypatch.setattr(orchestrator, "check_tcp_ports", fake_scan)
    cache = orchestrator._PortScanCache()

    first, first_reused = cache.scan("93.184.216.34", [80, 443], 1.5, 10)
    second, second_reused = cache.scan("93.184.216.34", [80, 443], 1.5, 10)

    assert first == second
    assert first_reused is False
    assert second_reused is True
    assert calls == ["93.184.216.34"]


def test_network_scan_assesses_every_resolved_ip_with_truthful_endpoint_counts(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
            "allow_internal_targets": False,
        }
    )
    profile = orchestrator.ScanProfile(
        name="safe",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=[],
    )
    port_calls: list[str] = []
    http_calls: list[str] = []
    tls_calls: list[str] = []

    monkeypatch.setattr(
        orchestrator,
        "resolve_host",
        lambda _hostname: ["93.184.216.34", "1.1.1.1", "93.184.216.34"],
    )

    def fake_ports(ip_address: str, *_args, **_kwargs):
        port_calls.append(ip_address)
        return [PortCheckResult(80, "tcp", "open", "http")]

    def fake_http(hostname: str, *_args, connect_ip: str, **_kwargs):
        http_calls.append(connect_ip)
        return [
            HttpProbeResult(
                url=f"{scheme}://{hostname}",
                requested_url=f"{scheme}://{hostname}",
                status_code=302 if scheme == "https" else 200,
                headers={"content-type": "text/html"},
                body_preview="ok",
                policy_event="cross_host_redirect_not_followed" if scheme == "https" else None,
            )
            for scheme in ("https", "http")
        ]

    def fake_tls(_hostname: str, connect_ip: str, ports: list[int], _timeout: float):
        tls_calls.append(connect_ip)
        return [(port, _healthy_tls()) for port in ports]

    monkeypatch.setattr(orchestrator, "check_tcp_ports", fake_ports)
    monkeypatch.setattr(orchestrator, "probe_http", fake_http)
    monkeypatch.setattr(orchestrator, "_check_tls_endpoints", fake_tls)

    result = orchestrator._scan_asset_network(
        "example.org",
        settings,
        profile,
        orchestrator._PortScanCache(),
    )

    assert result.resolved_ips == ["1.1.1.1", "93.184.216.34"]
    assert port_calls == result.resolved_ips
    assert http_calls == result.resolved_ips
    assert tls_calls == result.resolved_ips
    assert result.checks["ports"] == {
        "status": "completed",
        "planned": 2,
        "completed": 2,
        "attempted": 2,
        "shared_ip_cache": "origin",
        "shared_ip_cache_by_ip": {"1.1.1.1": "origin", "93.184.216.34": "origin"},
    }
    assert result.checks["http"] == {
        "status": "completed",
        "planned": 4,
        "completed": 4,
        "attempted": 4,
    }
    assert result.checks["tls"] == {
        "status": "completed",
        "planned": 2,
        "completed": 2,
        "attempted": 2,
    }
    assert [item.ip_address for item in result.port_results] == result.resolved_ips
    assert [item.ip_address for item in result.http_results] == [
        "1.1.1.1",
        "1.1.1.1",
        "93.184.216.34",
        "93.184.216.34",
    ]
    assert [(ip_address, port, tls.ip_address) for ip_address, port, tls in result.tls_results or []] == [
        ("1.1.1.1", 443, "1.1.1.1"),
        ("93.184.216.34", 443, "93.184.216.34"),
    ]
    assert len([item for item in result.errors if item["kind"] == "policy_event"]) == 2


def test_resolved_ip_cap_is_deterministic_and_reported_as_a_check_gap(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
            "max_resolved_ips_per_asset": 1,
        }
    )
    profile = orchestrator.ScanProfile(
        name="safe",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=[],
    )
    assessed: list[str] = []
    monkeypatch.setattr(
        orchestrator,
        "resolve_host",
        lambda _hostname: ["93.184.216.34", "8.8.8.8", "1.1.1.1"],
    )

    def fake_ports(ip_address: str, *_args, **_kwargs):
        assessed.append(ip_address)
        return [PortCheckResult(80, "tcp", "closed", "http")]

    def fake_http(hostname: str, *_args, connect_ip: str, **_kwargs):
        return [
            HttpProbeResult(
                url=f"{scheme}://{hostname}",
                requested_url=f"{scheme}://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
            )
            for scheme in ("https", "http")
        ]

    monkeypatch.setattr(orchestrator, "check_tcp_ports", fake_ports)
    monkeypatch.setattr(orchestrator, "probe_http", fake_http)
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, _ip, ports, _timeout: [(port, _healthy_tls()) for port in ports],
    )

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    assert result.resolved_ips == ["1.1.1.1", "8.8.8.8", "93.184.216.34"]
    assert result.assessed_ips == ["1.1.1.1"]
    assert assessed == ["1.1.1.1"]
    assert result.checks["dns"]["assessment_complete"] is False
    assert result.checks["dns"]["unassessed_ips"] == ["8.8.8.8", "93.184.216.34"]
    assert result.checks["ports"]["status"] == "limited"
    assert result.checks["ports"]["planned"] == 3
    assert result.checks["ports"]["attempted"] == 1
    assert result.checks["ports"]["completed"] == 1
    assert result.checks["http"]["status"] == "limited"
    assert result.checks["http"]["planned"] == 6
    assert result.checks["http"]["attempted"] == 2
    assert result.checks["http"]["completed"] == 2
    assert result.checks["tls"]["status"] == "limited"
    assert result.checks["tls"]["planned"] == 3
    assert result.checks["tls"]["attempted"] == 1
    assert result.checks["tls"]["completed"] == 1
    cap_diagnostic = next(item for item in result.errors if item["stage"] == "ip_assessment")
    assert cap_diagnostic["kind"] == "policy_event"
    assert cap_diagnostic["policy_event"] == "resolved_ip_cap_applied"


def test_exposure_failures_are_not_completed_and_have_endpoint_diagnostics(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
        }
    )
    profile = orchestrator.ScanProfile(
        name="aggressive",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=["/.env"],
    )
    monkeypatch.setattr(orchestrator, "resolve_host", lambda _hostname: ["93.184.216.34"])
    monkeypatch.setattr(
        orchestrator,
        "check_tcp_ports",
        lambda *_args, **_kwargs: [PortCheckResult(80, "tcp", "open", "http")],
    )
    monkeypatch.setattr(
        orchestrator,
        "probe_http",
        lambda hostname, *_args, **_kwargs: [
            HttpProbeResult(
                url=f"{scheme}://{hostname}",
                requested_url=f"{scheme}://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
            )
            for scheme in ("https", "http")
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, _ip, ports, _timeout: [(port, _healthy_tls()) for port in ports],
    )

    def fake_exposure(_hostname: str, _paths: list[str], *_args, base_urls: list[str], **_kwargs):
        return [
            WebExposureProbeResult(
                url=f"{base_urls[0]}/.env",
                requested_url=f"{base_urls[0]}/.env",
                path="/.env",
                status_code=200,
                headers={},
                body_preview="not a secret",
            ),
            WebExposureProbeResult(
                url=f"{base_urls[1]}/.env",
                requested_url=f"{base_urls[1]}/.env",
                path="/.env",
                status_code=None,
                headers={},
                body_preview="",
                error="ReadTimeout: endpoint timed out",
                error_type="network_timeout",
                attempts=2,
            ),
        ]

    monkeypatch.setattr(orchestrator, "probe_web_exposure_paths", fake_exposure)

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    assert result.checks["web_exposure"]["status"] == "failed"
    assert result.checks["web_exposure"]["planned"] == 2
    assert result.checks["web_exposure"]["attempted"] == 2
    assert result.checks["web_exposure"]["completed"] == 1
    diagnostic = next(item for item in result.errors if item["stage"] == "web_exposure_endpoint")
    assert diagnostic["kind"] == "network_timeout"
    assert diagnostic["attempts"] == 2
    assert "93.184.216.34" in diagnostic["target"]


def test_repeated_tls_path_failures_are_one_aggregated_diagnostic(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
        }
    )
    profile = orchestrator.ScanProfile(
        name="aggressive",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=["/.env", "/admin"],
    )
    mismatch = "Hostname mismatch, certificate is not valid for 'example.org'."
    fallback_error = (
        "TLS verification failed; response collected with verification disabled: "
        "certificate verify failed: Hostname mismatch, certificate is not valid for 'example.org'."
    )
    monkeypatch.setattr(orchestrator, "resolve_host", lambda _hostname: ["93.184.216.34"])
    monkeypatch.setattr(
        orchestrator,
        "check_tcp_ports",
        lambda *_args, **_kwargs: [PortCheckResult(80, "tcp", "open", "http")],
    )
    monkeypatch.setattr(
        orchestrator,
        "probe_http",
        lambda hostname, *_args, **_kwargs: [
            HttpProbeResult(
                url=f"https://{hostname}",
                requested_url=f"https://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
                error=fallback_error,
                error_type="tls_verification_failed",
                tls_verified=False,
                attempts=2,
            ),
            HttpProbeResult(
                url=f"http://{hostname}",
                requested_url=f"http://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
            ),
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, _ip, ports, _timeout: [
            (port, replace(_healthy_tls(), status="hostname_mismatch", error=mismatch))
            for port in ports
        ],
    )

    def fake_exposure(_hostname: str, paths: list[str], *_args, base_urls: list[str], **_kwargs):
        return [
            WebExposureProbeResult(
                url=f"{base_url}{path}",
                requested_url=f"{base_url}{path}",
                path=path,
                status_code=200,
                headers={},
                body_preview="ok",
                error=fallback_error if base_url.startswith("https://") else None,
                error_type="tls_verification_failed" if base_url.startswith("https://") else None,
                tls_verified=not base_url.startswith("https://"),
                attempts=2 if base_url.startswith("https://") else 1,
            )
            for base_url in base_urls
            for path in paths
        ]

    monkeypatch.setattr(orchestrator, "probe_web_exposure_paths", fake_exposure)

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    tls_diagnostics = [item for item in result.errors if item["kind"] == "tls_validation"]
    assert len(tls_diagnostics) == 1
    assert tls_diagnostics[0]["stage"] == "tls_observation"
    assert tls_diagnostics[0]["error_type"] == "hostname_mismatch"
    assert tls_diagnostics[0]["occurrences"] == 4
    assert tls_diagnostics[0]["target"] == "example.org:443 via 93.184.216.34"


def test_endpoint_execution_counts_separate_attempts_from_structured_outcomes(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
        }
    )
    profile = orchestrator.ScanProfile(
        name="safe",
        ports=[8443],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=[],
    )
    monkeypatch.setattr(orchestrator, "resolve_host", lambda _hostname: ["93.184.216.34"])
    monkeypatch.setattr(
        orchestrator,
        "check_tcp_ports",
        lambda *_args, **_kwargs: [PortCheckResult(8443, "tcp", "open", "https-alt")],
    )
    monkeypatch.setattr(
        orchestrator,
        "probe_http",
        lambda hostname, *_args, **_kwargs: [
            HttpProbeResult(
                url=f"https://{hostname}",
                requested_url=f"https://{hostname}",
                status_code=200,
                headers={},
                body_preview="recovered response",
                error="TLS verification failed; response collected with verification disabled",
                error_type="tls_verification_failed",
                tls_verified=False,
            ),
            HttpProbeResult(
                url=f"http://{hostname}",
                requested_url=f"http://{hostname}",
                status_code=None,
                headers={},
                body_preview="",
                error="ReadTimeout: endpoint timed out",
                error_type="network_timeout",
                attempts=2,
            ),
            HttpProbeResult(
                url=f"https://{hostname}:8443",
                requested_url=f"https://{hostname}:8443",
                status_code=204,
                headers={},
                body_preview="",
            ),
        ],
    )
    known_validation_failure = replace(
        _healthy_tls(),
        status="self_signed",
        error="self-signed certificate",
        certificate_verified=False,
    )
    execution_failure = SslCheckResult(
        None,
        None,
        [],
        None,
        None,
        None,
        None,
        None,
        "timeout",
        "TLS connection timed out",
    )
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, _ip, _ports, _timeout: [
            (443, known_validation_failure),
            (8443, execution_failure),
        ],
    )

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    assert result.checks["http"]["status"] == "failed"
    assert result.checks["http"]["planned"] == 3
    assert result.checks["http"]["attempted"] == 3
    assert result.checks["http"]["completed"] == 2
    assert result.checks["tls"]["status"] == "failed"
    assert result.checks["tls"]["planned"] == 2
    assert result.checks["tls"]["attempted"] == 2
    assert result.checks["tls"]["completed"] == 1
    assert any(
        item["stage"] == "http_endpoint" and item.get("error_type") == "network_timeout"
        for item in result.errors
    )
    assert any(
        item["stage"] == "tls_observation" and "8443" in item["target"]
        for item in result.errors
    )


def test_split_horizon_dns_scans_public_answers_and_excludes_private_answers(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
            "allow_internal_targets": False,
            "public_dns_enabled": True,
        }
    )
    profile = orchestrator.ScanProfile(
        name="safe",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=[],
    )
    port_calls: list[str] = []
    monkeypatch.setattr(orchestrator, "resolve_host", lambda _hostname: ["10.10.10.10"])
    monkeypatch.setattr(
        orchestrator,
        "resolve_public_host",
        lambda *_args, **_kwargs: PublicDnsResolution(
            addresses=["93.184.216.34"],
            complete=True,
            errors={},
            nameservers=("1.1.1.1", "8.8.8.8"),
        ),
    )

    def fake_ports(ip_address: str, *_args, **_kwargs):
        port_calls.append(ip_address)
        return [PortCheckResult(80, "tcp", "closed", "http")]

    monkeypatch.setattr(orchestrator, "check_tcp_ports", fake_ports)
    monkeypatch.setattr(
        orchestrator,
        "probe_http",
        lambda hostname, *_args, **_kwargs: [
            HttpProbeResult(
                url=f"{scheme}://{hostname}",
                requested_url=f"{scheme}://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
            )
            for scheme in ("https", "http")
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, _ip, ports, _timeout: [(port, _healthy_tls()) for port in ports],
    )

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    assert result.resolved_ips == ["10.10.10.10", "93.184.216.34"]
    assert result.assessed_ips == ["93.184.216.34"]
    assert port_calls == ["93.184.216.34"]
    assert result.checks["dns"]["system_addresses"] == ["10.10.10.10"]
    assert result.checks["dns"]["public_addresses"] == ["93.184.216.34"]
    assert result.checks["dns"]["excluded_non_public_ips"] == ["10.10.10.10"]
    policy = next(item for item in result.errors if item.get("policy_event") == "non_public_addresses_excluded")
    assert policy["severity"] == "info"


def test_public_dns_still_assesses_target_when_system_resolver_times_out(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
            "allow_internal_targets": False,
            "public_dns_enabled": True,
        }
    )
    profile = orchestrator.ScanProfile(
        name="safe",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=[],
    )
    monkeypatch.setattr(
        orchestrator,
        "resolve_host",
        lambda _hostname: (_ for _ in ()).throw(DnsResolutionTimeout("system resolver timed out")),
    )
    monkeypatch.setattr(
        orchestrator,
        "resolve_public_host",
        lambda *_args, **_kwargs: PublicDnsResolution(
            addresses=["93.184.216.34"],
            complete=True,
            errors={},
            nameservers=("1.1.1.1", "8.8.8.8"),
        ),
    )
    monkeypatch.setattr(
        orchestrator,
        "check_tcp_ports",
        lambda ip_address, *_args, **_kwargs: [
            PortCheckResult(80, "tcp", "closed", "http", ip_address=ip_address)
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "probe_http",
        lambda hostname, *_args, **_kwargs: [
            HttpProbeResult(
                url=f"{scheme}://{hostname}",
                requested_url=f"{scheme}://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
            )
            for scheme in ("https", "http")
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, _ip, ports, _timeout: [(port, _healthy_tls()) for port in ports],
    )

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    assert result.resolved_ips == ["93.184.216.34"]
    assert result.assessed_ips == ["93.184.216.34"]
    assert result.checks["dns"]["status"] == "failed"
    assert result.checks["dns"]["system_dns_complete"] is False
    assert "system resolver timed out" in result.checks["dns"]["system_dns_error"]
    assert any(item["stage"] == "dns_resolution" for item in result.errors)


def test_exposure_budget_is_shared_across_all_assessed_ips(monkeypatch) -> None:
    settings = get_settings().model_copy(
        update={
            "scan_timeout_seconds": 0.1,
            "scan_concurrency": 2,
            "port_scan_concurrency": 2,
            "max_exposure_requests_per_asset": 4,
            "public_dns_enabled": False,
        }
    )
    profile = orchestrator.ScanProfile(
        name="aggressive",
        ports=[80],
        max_assets=10,
        asset_timeout_seconds=10,
        exposure_paths=["/.env", "/.git/config", "/backup.zip", "/swagger.json"],
    )
    monkeypatch.setattr(orchestrator, "resolve_host", lambda _hostname: ["1.1.1.1", "93.184.216.34"])
    monkeypatch.setattr(
        orchestrator,
        "check_tcp_ports",
        lambda ip_address, *_args, **_kwargs: [
            PortCheckResult(80, "tcp", "open", "http", ip_address=ip_address)
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "probe_http",
        lambda hostname, *_args, connect_ip, **_kwargs: [
            HttpProbeResult(
                url=f"{scheme}://{hostname}",
                requested_url=f"{scheme}://{hostname}",
                status_code=200,
                headers={},
                body_preview="ok",
                ip_address=connect_ip,
            )
            for scheme in ("https", "http")
        ],
    )
    monkeypatch.setattr(
        orchestrator,
        "_check_tls_endpoints",
        lambda _hostname, ip_address, ports, _timeout: [
            (port, replace(_healthy_tls(), ip_address=ip_address)) for port in ports
        ],
    )
    exposure_calls: list[tuple[str, int]] = []

    def fake_exposure(
        hostname: str,
        paths: list[str],
        *_args,
        base_urls: list[str],
        connect_ip: str,
        request_budget,
        **_kwargs,
    ):
        exposure_calls.append((connect_ip, len(paths)))
        results = []
        for base_url in base_urls:
            for path in paths:
                assert request_budget.try_consume()
                results.append(
                    WebExposureProbeResult(
                        url=f"{base_url}{path}",
                        requested_url=f"{base_url}{path}",
                        path=path,
                        status_code=404,
                        headers={},
                        body_preview="",
                        ip_address=connect_ip,
                        wire_requests=1,
                    )
                )
        return results

    monkeypatch.setattr(orchestrator, "probe_web_exposure_paths", fake_exposure)

    result = orchestrator._scan_asset_network("example.org", settings, profile)

    assert exposure_calls == [("1.1.1.1", 1), ("93.184.216.34", 1)]
    assert len(result.exposure_results) == 4
    assert result.checks["web_exposure"]["status"] == "limited"
    assert result.checks["web_exposure"]["policy_limited"] is True
    assert result.checks["web_exposure"]["request_budget"] == 4
    assert result.checks["web_exposure"]["request_budget_unit"] == "wire_requests"
    assert result.checks["web_exposure"]["wire_requests_used"] == 4
    assert result.checks["web_exposure"]["wire_requests_remaining"] == 0
    assert result.checks["web_exposure"]["budget_strategy"] == (
        "fair_share_logical_scheduling_with_shared_wire_request_tokens"
    )


def test_exposure_observation_persists_wire_request_evidence() -> None:
    result = WebExposureProbeResult(
        url="https://example.org/final",
        requested_url="https://example.org/.env",
        path="/.env",
        status_code=200,
        headers={},
        body_preview="",
        redirect_chain=["https://example.org/final"],
        attempts=2,
        wire_requests=3,
    )

    observation = orchestrator._exposure_observation(result)

    assert observation["attempts"] == 2
    assert observation["wire_requests"] == 3
    assert observation["redirect_chain"] == ["https://example.org/final"]


def test_divergent_same_rule_findings_keep_distinct_ip_identity() -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        candidate = SubdomainCandidate(
            hostname=project.main_domain,
            ip_addresses=["1.1.1.1", "93.184.216.34"],
            source="dns_resolution",
            status="active",
        )
        manifest = ScanAssetResult(
            project_id=project.id,
            scan_id=scan.id,
            hostname=project.main_domain,
            ip_addresses=candidate.ip_addresses,
            source=candidate.source,
            discovery_status="active",
        )
        db.add(manifest)
        db.flush()
        network = AssetNetworkResult(
            hostname=project.main_domain,
            resolved_ips=candidate.ip_addresses,
            http_results=[],
            ssl_result=None,
            port_results=[
                PortCheckResult(
                    3000,
                    "tcp",
                    "open",
                    "node-dev",
                    banner="backend-a",
                    ip_address="1.1.1.1",
                ),
                PortCheckResult(
                    3000,
                    "tcp",
                    "open",
                    "node-dev",
                    banner="backend-b",
                    ip_address="93.184.216.34",
                ),
            ],
            exposure_results=[],
            checks={
                "dns": {"status": "completed", "planned": 1, "completed": 1},
                "ports": {"status": "completed", "planned": 2, "completed": 2},
                "http": {"status": "completed", "planned": 0, "completed": 0},
                "tls": {"status": "completed", "planned": 0, "completed": 0},
            },
            errors=[],
            tls_results=[],
        )

        orchestrator._persist_network_result(db, project, scan, candidate, network)

        findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.fingerprint)))
        assert len(findings) == 2
        assert {finding.title for finding in findings} == {"Development port exposed"}
        assert {finding.evidence["ip_address"] for finding in findings} == {
            "1.1.1.1",
            "93.184.216.34",
        }
        assert len({finding.fingerprint for finding in findings}) == 2
        assert [row["ip_address"] for row in manifest.port_observations] == [
            "1.1.1.1",
            "93.184.216.34",
        ]
    finally:
        db.close()


def test_fatal_orchestrator_error_terminalizes_unfinished_manifests(monkeypatch) -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        _patch_scan(monkeypatch, project.main_domain, _network_result(project.main_domain))
        monkeypatch.setattr(
            orchestrator,
            "_check_scan_health",
            lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("coordinator failure")),
        )

        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        manifest = db.scalar(select(ScanAssetResult).where(ScanAssetResult.scan_id == scan.id))
        assert manifest is not None
        assert scan.status == "failed"
        assert scan.assets_failed == 1
        assert scan.checks_failed == 4
        assert scan.coverage_percent == 0
        assert "coordinator failure" in (scan.partial_reason or "")
        assert manifest.scan_status == "not_scanned"
        assert manifest.checks["scan"]["status"] == "failed"
        assert manifest.errors[0]["stage"] == "scan"
    finally:
        db.close()


def test_scan_deadline_records_all_unfinished_stage_outcomes(monkeypatch) -> None:
    from app.services.scan_repair import repair_stale_scan_summary

    db = _session()
    try:
        project, scan = _project_and_scan(db)
        _patch_scan(monkeypatch, project.main_domain, _network_result(project.main_domain))

        def expire(*args, **kwargs):
            raise orchestrator._ScanCancelled("Scan exceeded its test deadline.")

        monkeypatch.setattr(orchestrator, "_check_scan_health", expire)
        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        manifest = db.scalar(select(ScanAssetResult).where(ScanAssetResult.scan_id == scan.id))
        assert scan.status == "partial"
        assert scan.assets_scanned == scan.assets_failed == 1
        assert scan.checks_completed == scan.checks_failed == 0
        assert scan.checks_skipped == 4
        assert manifest.scan_status == "not_scanned"
        assert set(manifest.checks) == {"dns", "ports", "http", "tls"}
        assert all(check["status"] == "skipped" for check in manifest.checks.values())
        assert repair_stale_scan_summary(db, scan) is False
    finally:
        db.close()


def test_inconclusive_rescan_preserves_known_active_asset(monkeypatch) -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        previous = utc_now() - timedelta(days=1)
        asset = Asset(
            project_id=project.id,
            hostname=project.main_domain,
            status="active",
            first_seen_at=previous,
            last_seen_at=previous,
        )
        db.add(asset)
        db.commit()
        _patch_scan(monkeypatch, project.main_domain, _network_result(project.main_domain))

        def assessment_error(*args, **kwargs):
            raise orchestrator._DnsAssessmentIncomplete("DNS result was inconclusive.")

        monkeypatch.setattr(orchestrator, "_scan_asset_network", assessment_error)
        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        db.refresh(asset)
        assert scan.status == "partial"
        assert asset.status == "active"
        assert db.scalar(select(func.count()).select_from(Change).where(
            Change.scan_id == scan.id, Change.change_type == "subdomain_disappeared"
        )) == 0
    finally:
        db.close()


def test_expired_authorization_blocks_queued_execution(monkeypatch) -> None:
    db = _session()
    try:
        project, scan = _project_and_scan(db)
        project.authorization_expires_at = utc_now() - timedelta(seconds=1)
        db.commit()
        monkeypatch.setattr(orchestrator, "_scan_asset_network", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("network called")))

        orchestrator.run_project_scan(scan.id, db)

        db.refresh(scan)
        assert scan.status == "failed"
        assert scan.error_message == "Project authorization has expired."
        assert db.scalar(select(func.count()).select_from(ScanAssetResult).where(ScanAssetResult.scan_id == scan.id)) == 0
    finally:
        db.close()


def test_persisted_response_headers_redact_credentials() -> None:
    redacted = orchestrator._redacted_headers(
        {
            "Set-Cookie": "session=super-secret",
            "X-Api-Key": "api-secret",
            "Authentication-Info": "nextnonce=secret",
            "Content-Type": "text/html",
        }
    )

    assert redacted["Set-Cookie"] == "<redacted>"
    assert redacted["X-Api-Key"] == "<redacted>"
    assert redacted["Authentication-Info"] == "<redacted>"
    assert redacted["Content-Type"] == "text/html"
