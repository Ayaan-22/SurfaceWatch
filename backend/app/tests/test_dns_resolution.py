from concurrent.futures import ThreadPoolExecutor
import socket
from threading import Event, Lock

import pytest

from app.scanner import dns


def test_concurrent_dns_timeouts_start_when_each_lookup_runs(monkeypatch) -> None:
    release = Event()
    all_started = Event()
    started = 0
    lock = Lock()

    def fake_getaddrinfo(*args, **kwargs):
        nonlocal started
        with lock:
            started += 1
            if started == 6:
                all_started.set()
        release.wait(timeout=0.5)
        return [(None, None, None, None, ("93.184.216.34", 0))]

    monkeypatch.setattr(dns.socket, "getaddrinfo", fake_getaddrinfo)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(dns.resolve_host, f"host-{index}.example.com", 0.25) for index in range(6)]
        assert all_started.wait(timeout=0.15)
        release.set()

    assert [future.result() for future in futures] == [["93.184.216.34"]] * 6


def test_dns_distinguishes_nxdomain_from_transient_resolver_failure(monkeypatch) -> None:
    monkeypatch.setattr(
        dns.socket,
        "getaddrinfo",
        lambda *args, **kwargs: (_ for _ in ()).throw(socket.gaierror(socket.EAI_NONAME, "not found")),
    )
    assert dns.resolve_host("missing.example.com", 0.1) == []

    monkeypatch.setattr(
        dns.socket,
        "getaddrinfo",
        lambda *args, **kwargs: (_ for _ in ()).throw(socket.gaierror(socket.EAI_AGAIN, "try again")),
    )
    with pytest.raises(dns.DnsResolutionError, match="try again"):
        dns.resolve_host("temporary.example.com", 0.1)


def test_dns_timeout_is_not_reported_as_no_records(monkeypatch) -> None:
    release = Event()

    def blocking_getaddrinfo(*args, **kwargs):
        release.wait(timeout=1)
        return []

    monkeypatch.setattr(dns.socket, "getaddrinfo", blocking_getaddrinfo)

    with pytest.raises(dns.DnsResolutionTimeout, match="exceeded"):
        dns.resolve_host("slow.example.com", 0.01)

    release.set()


def test_public_dns_resolution_combines_a_and_aaaa_with_provenance(monkeypatch) -> None:
    def fake_query(_hostname: str, record_type: str, _nameservers: tuple[str, ...], _timeout: float):
        return ["93.184.216.34"] if record_type == "A" else ["2606:2800:220:1:248:1893:25c8:1946"]

    monkeypatch.setattr(dns, "_query_public_record", fake_query)

    result = dns.resolve_public_host(
        "example.org",
        timeout=0.1,
        nameservers=("1.1.1.1", "8.8.8.8"),
    )

    assert result.complete is True
    assert result.errors == {}
    assert result.nameservers == ("1.1.1.1", "8.8.8.8")
    assert result.addresses == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
