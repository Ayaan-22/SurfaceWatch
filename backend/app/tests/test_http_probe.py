import httpx

from app.scanner import http_probe
from app.scanner.http_probe import (
    HttpProbeResult,
    OutboundRequestBudget,
    _pinned_connection_url,
    _redirect_is_in_scope,
    http_targets,
)


def _install_mock_transport(monkeypatch, handler) -> None:
    client_type = httpx.Client

    def client_factory(**kwargs):
        return client_type(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(http_probe.httpx, "Client", client_factory)


def test_http_targets_include_confirmed_alternate_web_ports_without_duplicates() -> None:
    assert http_targets("example.org", [80, 443, 8080, 8443, 8080, 22]) == [
        "https://example.org",
        "http://example.org",
        "http://example.org:8080",
        "https://example.org:8443",
    ]


def test_redirect_scope_rejects_cross_host_and_non_http_destinations() -> None:
    assert _redirect_is_in_scope("https://example.org/login", "example.org")
    assert not _redirect_is_in_scope("https://accounts.example.net/login", "example.org")
    assert not _redirect_is_in_scope("file:///etc/passwd", "example.org")


def test_pinned_connection_url_preserves_virtual_host_and_port() -> None:
    assert _pinned_connection_url("https://example.org:8443/admin?q=1", "2001:4860:4860::8888") == (
        "https://[2001:4860:4860::8888]:8443/admin?q=1",
        "example.org:8443",
    )


def test_transient_timeout_retries_once_and_recovers(monkeypatch) -> None:
    requests = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        if requests == 1:
            raise httpx.ReadTimeout("temporary timeout", request=request)
        return httpx.Response(200, text="ok", request=request)

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(http_probe.time, "sleep", sleeps.append)

    result = http_probe.probe_url(
        "http://example.org",
        "example.org",
        1,
        1024,
        2,
        connect_ip="93.184.216.34",
    )

    assert requests == 2
    assert sleeps == [http_probe._TRANSIENT_RETRY_BACKOFF_SECONDS]
    assert result.status_code == 200
    assert result.error is None
    assert result.error_type is None
    assert result.attempts == 2
    assert result.wire_requests == 2
    assert result.ip_address == "93.184.216.34"


def test_transient_timeout_retry_exhaustion_is_classified(monkeypatch) -> None:
    requests = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        raise httpx.ReadTimeout("endpoint timed out", request=request)

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(http_probe.time, "sleep", sleeps.append)

    result = http_probe.probe_url("http://example.org", "example.org", 1, 1024, 2)

    assert requests == 2
    assert len(sleeps) == 1
    assert result.status_code is None
    assert result.error_type == "network_timeout"
    assert result.attempts == 2
    assert result.wire_requests == 2


def test_definitive_http_response_is_not_retried(monkeypatch) -> None:
    requests = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(503, text="unavailable", request=request)

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(http_probe.time, "sleep", sleeps.append)

    result = http_probe.probe_url("http://example.org", "example.org", 1, 1024, 2)

    assert requests == 1
    assert sleeps == []
    assert result.status_code == 503
    assert result.attempts == 1
    assert result.wire_requests == 1


def test_cross_host_redirect_is_a_policy_event_not_an_error(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"location": "https://accounts.example.net/login"},
            request=request,
        )

    _install_mock_transport(monkeypatch, handler)

    result = http_probe.probe_url("https://example.org", "example.org", 1, 1024, 2)

    assert result.status_code == 302
    assert result.redirect_chain == ["https://accounts.example.net/login"]
    assert result.error is None
    assert result.error_type is None
    assert result.policy_event == "cross_host_redirect_not_followed"
    assert result.attempts == 1
    assert result.wire_requests == 1


def test_redirect_limit_failure_is_classified(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"}, request=request)

    _install_mock_transport(monkeypatch, handler)

    result = http_probe.probe_url("https://example.org", "example.org", 1, 1024, 0)

    assert result.status_code is None
    assert result.error_type == "redirect_limit_exceeded"
    assert result.attempts == 1
    assert result.wire_requests == 1


def test_wire_request_budget_stops_a_transient_retry_before_second_send(monkeypatch) -> None:
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        raise httpx.ReadTimeout("temporary timeout", request=request)

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(http_probe.time, "sleep", lambda _seconds: None)
    budget = OutboundRequestBudget(1)

    result = http_probe.probe_url(
        "http://example.org",
        "example.org",
        1,
        1024,
        2,
        request_budget=budget,
    )

    assert requests == 1
    assert budget.used == 1
    assert result.attempts == 1
    assert result.wire_requests == 1
    assert result.error_type == "request_budget_exhausted"
    assert result.policy_event == "outbound_request_budget_exhausted"
    assert "network_timeout" in (result.error or "")


def test_wire_request_budget_stops_an_in_scope_redirect_before_second_send(monkeypatch) -> None:
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(302, headers={"location": "/next"}, request=request)

    _install_mock_transport(monkeypatch, handler)
    budget = OutboundRequestBudget(1)

    result = http_probe.probe_url(
        "https://example.org/start",
        "example.org",
        1,
        1024,
        3,
        request_budget=budget,
    )

    assert requests == 1
    assert budget.used == 1
    assert result.redirect_chain == ["https://example.org/next"]
    assert result.wire_requests == 1
    assert result.error_type == "request_budget_exhausted"
    assert result.policy_event == "outbound_request_budget_exhausted"


def test_wire_request_budget_stops_invalid_tls_fallback_before_second_send(monkeypatch) -> None:
    client_type = httpx.Client
    requests = 0

    def client_factory(**kwargs):
        verify_tls = kwargs.get("verify", True)

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal requests
            requests += 1
            if verify_tls:
                raise httpx.ConnectError(
                    "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed",
                    request=request,
                )
            return httpx.Response(200, text="fallback", request=request)

        return client_type(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(http_probe.httpx, "Client", client_factory)
    budget = OutboundRequestBudget(1)

    result = http_probe.probe_url_resilient(
        "https://example.org",
        "example.org",
        1,
        1024,
        2,
        request_budget=budget,
    )

    assert requests == 1
    assert budget.used == 1
    assert result.status_code is None
    assert result.attempts == 1
    assert result.wire_requests == 1
    assert result.error_type == "request_budget_exhausted"
    assert result.policy_event == "outbound_request_budget_exhausted"
    assert "TLS verification had already failed" in (result.error or "")


def test_invalid_tls_fallback_preserves_verification_error_and_response(monkeypatch) -> None:
    calls: list[bool] = []

    def fake_probe(*args, **kwargs):
        verify_tls = args[-1]
        calls.append(verify_tls)
        if verify_tls:
            return HttpProbeResult(
                url="https://example.org",
                requested_url="https://example.org",
                status_code=None,
                headers={},
                body_preview="",
                error="[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed",
                error_type="tls_verification_failed",
            )
        return HttpProbeResult(
            url="https://example.org",
            requested_url="https://example.org",
            status_code=200,
            headers={"server": "nginx"},
            body_preview="ok",
            tls_verified=False,
        )

    monkeypatch.setattr(http_probe, "probe_url", fake_probe)

    result = http_probe.probe_url_resilient("https://example.org", "example.org", 1, 1024, 2, "93.184.216.34")

    assert calls == [True, False]
    assert result.status_code == 200
    assert result.tls_verified is False
    assert "TLS verification failed" in (result.error or "")
    assert result.error_type == "tls_verification_failed"
    assert result.attempts == 2
    assert result.wire_requests == 2
