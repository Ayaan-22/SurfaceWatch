import ipaddress

import pytest

from app.scanner import orchestrator
from app.scanner.dns import PublicDnsResolution


@pytest.fixture(autouse=True)
def isolate_tests_from_live_public_dns(monkeypatch):
    """Keep scanner unit tests deterministic and offline by default."""
    def mirror_system_resolution(hostname, timeout=3.0, nameservers=("1.1.1.1", "8.8.8.8")):
        # Most orchestrator tests already replace resolve_host with their exact
        # fixture. Mirror that answer so the new independent public-DNS safety
        # view does not invalidate otherwise unrelated endpoint tests.
        addresses = sorted(
            dict.fromkeys(orchestrator.resolve_host(hostname)),
            key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))),
        )
        return PublicDnsResolution(
            addresses=addresses,
            complete=True,
            errors={},
            nameservers=tuple(nameservers),
        )

    monkeypatch.setattr(
        orchestrator,
        "resolve_public_host",
        mirror_system_resolution,
    )
