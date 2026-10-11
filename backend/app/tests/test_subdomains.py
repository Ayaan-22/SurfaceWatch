import time

import httpx

from app.scanner import subdomains


def test_extract_crtsh_hostnames_deduplicates_wildcards_and_sans() -> None:
    rows = [
        {"name_value": "*.example.com\napi.example.com\noutside.test", "common_name": "www.example.com"},
        {"name_value": "API.EXAMPLE.COM.", "common_name": None},
    ]

    assert subdomains._extract_crtsh_hostnames("example.com", rows) == {
        "api.example.com",
        "example.com",
        "www.example.com",
    }


def test_extract_certspotter_hostnames_reads_dns_names() -> None:
    rows = [
        {"dns_names": ["*.example.com", "shop.example.com", "ignored.test"]},
        {"dns_names": ["SHOP.EXAMPLE.COM."]},
    ]

    assert subdomains._extract_certspotter_hostnames("example.com", rows) == {
        "example.com",
        "shop.example.com",
    }


def _certspotter_response(
    rows: list[dict[str, object]],
    *,
    url: str,
    link: str | None = None,
) -> httpx.Response:
    headers = {"Link": link} if link else None
    return httpx.Response(
        200,
        json=rows,
        headers=headers,
        request=httpx.Request("GET", url),
    )


def test_certspotter_follows_rfc_next_links_and_deduplicates_all_pages(monkeypatch) -> None:
    next_url = f"{subdomains.CERTSPOTTER_URL}?after=second-page"
    responses = [
        _certspotter_response(
            [{"dns_names": ["z.example.com", "shared.example.com"]}],
            url=subdomains.CERTSPOTTER_URL,
            link=(
                '<https://docs.example.test/>; rel="help"; title="docs, archive", '
                f'<{next_url}>; rel="NEXT"'
            ),
        ),
        _certspotter_response(
            [{"dns_names": ["a.example.com", "SHARED.EXAMPLE.COM."]}],
            url=next_url,
        ),
    ]
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_get(url: str, **kwargs: object) -> httpx.Response:
        calls.append((url, kwargs))
        return responses.pop(0)

    monkeypatch.setattr(subdomains.httpx, "get", fake_get)

    hostnames = subdomains._certspotter_hostnames("example.com", 1.25)

    assert hostnames == {
        "a.example.com",
        "shared.example.com",
        "z.example.com",
    }
    assert [url for url, _ in calls] == [subdomains.CERTSPOTTER_URL, next_url]
    assert calls[0][1]["params"] == {
        "domain": "example.com",
        "include_subdomains": "true",
        "expand": "dns_names",
    }
    assert "params" not in calls[1][1]
    assert [kwargs["timeout"] for _, kwargs in calls] == [1.25, 1.25]


def test_certspotter_resolves_relative_next_link(monkeypatch) -> None:
    responses = [
        _certspotter_response(
            [{"dns_names": ["first.example.com"]}],
            url=subdomains.CERTSPOTTER_URL,
            link='<?after=next>; rel="next"',
        ),
        _certspotter_response(
            [{"dns_names": ["second.example.com"]}],
            url=f"{subdomains.CERTSPOTTER_URL}?after=next",
        ),
    ]
    requested_urls: list[str] = []

    def fake_get(url: str, **kwargs: object) -> httpx.Response:
        requested_urls.append(url)
        return responses.pop(0)

    monkeypatch.setattr(subdomains.httpx, "get", fake_get)

    assert subdomains._certspotter_hostnames("example.com", 0.5) == {
        "first.example.com",
        "second.example.com",
    }
    assert requested_urls[-1] == f"{subdomains.CERTSPOTTER_URL}?after=next"


def test_certspotter_page_cap_is_explicit_and_retains_partial_names(monkeypatch) -> None:
    response = _certspotter_response(
        [{"dns_names": ["first.example.com"]}],
        url=subdomains.CERTSPOTTER_URL,
        link=f'<{subdomains.CERTSPOTTER_URL}?after=still-more>; rel="next"',
    )
    monkeypatch.setattr(subdomains.httpx, "get", lambda url, **kwargs: response)

    outcome = subdomains._run_passive_source(
        lambda domain, timeout: subdomains._certspotter_hostnames(
            domain,
            timeout,
            max_pages=1,
        ),
        "example.com",
        0.5,
    )

    assert outcome.hostnames == {"first.example.com"}
    assert isinstance(outcome.error, subdomains.CertSpotterPaginationLimitError)
    assert subdomains._source_error_type(outcome.error) == "pagination_limit"
    assert outcome.attempts == 1


def test_certspotter_total_time_cap_retains_completed_pages(monkeypatch) -> None:
    response = _certspotter_response(
        [{"dns_names": ["first.example.com"]}],
        url=subdomains.CERTSPOTTER_URL,
        link=f'<{subdomains.CERTSPOTTER_URL}?after=next>; rel="next"',
    )
    moments = iter([0.0, 0.0, subdomains.CERTSPOTTER_MAX_TOTAL_SECONDS + 1])
    monkeypatch.setattr(subdomains.time, "monotonic", lambda: next(moments))
    monkeypatch.setattr(subdomains.httpx, "get", lambda url, **kwargs: response)

    try:
        subdomains._certspotter_hostnames("example.com", subdomains.CERTSPOTTER_MAX_TOTAL_SECONDS)
    except subdomains.CertSpotterPaginationLimitError as exc:
        assert set(exc.hostnames) == {"first.example.com"}
        assert "total pagination budget" in str(exc)
    else:
        raise AssertionError("expected the total pagination budget to be reported")


def test_certspotter_cap_marks_provider_failed_without_dropping_partial_names(monkeypatch) -> None:
    def capped_source(domain: str, timeout_seconds: float) -> set[str]:
        raise subdomains.CertSpotterPaginationLimitError(
            "CertSpotter page cap reached (1)",
            {f"first.{domain}"},
        )

    monkeypatch.setattr(subdomains, "_certificate_transparency_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", capped_source)
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout: set())

    results, statuses = subdomains._collect_passive_sources("example.com", 0.1)

    assert results["certspotter"] == {"first.example.com"}
    assert statuses["certspotter"].status == "failed"
    assert statuses["certspotter"].error_type == "pagination_limit"
    assert statuses["certspotter"].count == 1
    assert statuses["certspotter"].attempts == 1


def test_certspotter_name_cap_is_deterministic(monkeypatch) -> None:
    response = _certspotter_response(
        [{"dns_names": ["z.example.com", "a.example.com", "m.example.com"]}],
        url=subdomains.CERTSPOTTER_URL,
    )
    monkeypatch.setattr(subdomains.httpx, "get", lambda url, **kwargs: response)

    try:
        subdomains._certspotter_hostnames("example.com", 0.5, max_names=2)
    except subdomains.CertSpotterPaginationLimitError as exc:
        assert set(exc.hostnames) == {"a.example.com", "m.example.com"}
        assert "unique-name cap" in str(exc)
    else:
        raise AssertionError("expected the CertSpotter name cap to be reported")


def test_certspotter_rejects_cross_origin_next_link_with_partial_results(monkeypatch) -> None:
    response = _certspotter_response(
        [{"dns_names": ["safe.example.com"]}],
        url=subdomains.CERTSPOTTER_URL,
        link='<https://attacker.example.test/next>; rel="next"',
    )
    monkeypatch.setattr(subdomains.httpx, "get", lambda url, **kwargs: response)

    outcome = subdomains._run_passive_source(
        subdomains._certspotter_hostnames,
        "example.com",
        0.5,
    )

    assert outcome.hostnames == {"safe.example.com"}
    assert isinstance(outcome.error, subdomains.CertSpotterPaginationError)
    assert subdomains._source_error_type(outcome.error) == "pagination_error"
    assert outcome.attempts == 1


def test_extract_hackertarget_hostnames_reads_csv_rows() -> None:
    text = "example.com,203.0.113.1\napi.example.com,203.0.113.2\noutside.test,203.0.113.3"

    assert subdomains._extract_hackertarget_hostnames("example.com", text) == {
        "example.com",
        "api.example.com",
    }


def test_extract_rapiddns_hostnames_reads_table_cells() -> None:
    html = """
    <table>
      <tr><td>staging.example.com</td><td>203.0.113.10</td></tr>
      <tr><td>outside.test</td><td>A</td></tr>
      <tr><td>WWW.EXAMPLE.COM.</td><td>CNAME</td></tr>
    </table>
    """

    assert subdomains._extract_rapiddns_hostnames("example.com", html) == {
        "staging.example.com",
        "www.example.com",
    }


def test_passive_discovery_includes_certificate_transparency_results(monkeypatch) -> None:
    monkeypatch.setattr(
        subdomains,
        "_certificate_transparency_hostnames",
        lambda domain, timeout_seconds: {"shop.example.com", "cdn.example.com"},
    )
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout_seconds: {"dns.example.com"})
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout_seconds: {"rapid.example.com"})
    monkeypatch.setattr(subdomains, "resolve_host", lambda hostname: ["203.0.113.10"] if hostname == "shop.example.com" else [])

    candidates = subdomains.passive_seed_discovery("example.com", timeout_seconds=1.0, max_candidates=20)
    hostnames = {candidate.hostname for candidate in candidates}

    assert "shop.example.com" in hostnames
    assert "cdn.example.com" in hostnames
    assert "dns.example.com" in hostnames
    assert "rapid.example.com" in hostnames
    assert "api.example.com" in hostnames
    assert next(candidate for candidate in candidates if candidate.hostname == "shop.example.com").status == "active"
    assert next(candidate for candidate in candidates if candidate.hostname == "dns.example.com").source == "hostsearch"


def test_passive_discovery_respects_max_candidates_with_root_first(monkeypatch) -> None:
    monkeypatch.setattr(
        subdomains,
        "_certificate_transparency_hostnames",
        lambda domain, timeout_seconds: {f"asset-{index}.example.com" for index in range(20)},
    )
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "resolve_host", lambda hostname: [])

    candidates = subdomains.passive_seed_discovery("example.com", timeout_seconds=1.0, max_candidates=5)

    assert len(candidates) == 5
    assert candidates[0].hostname == "example.com"


def test_provider_assets_are_not_evicted_by_speculative_seed_order(monkeypatch) -> None:
    provider_names = {f"asset-{index:02d}.example.com" for index in range(20)}
    priority_hostname = "asset-19.example.com"
    monkeypatch.setattr(subdomains, "_certificate_transparency_hostnames", lambda domain, timeout: provider_names)
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(
        subdomains,
        "resolve_host",
        lambda hostname: ["93.184.216.34"] if hostname == priority_hostname else [],
    )

    result = subdomains.discover_subdomains("example.com", timeout_seconds=0.1, max_candidates=5)

    assert result.candidates[0].hostname == "example.com"
    assert result.candidates[1].hostname == priority_hostname
    assert all(candidate.source == "certificate_transparency" for candidate in result.candidates[1:])


def test_discovery_exposes_provider_failures_instead_of_silently_dropping_results(monkeypatch) -> None:
    monkeypatch.setattr(
        subdomains,
        "_certificate_transparency_hostnames",
        lambda domain, timeout_seconds: (_ for _ in ()).throw(RuntimeError("provider unavailable")),
    )
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout_seconds: {"shop.example.com"})
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "resolve_host", lambda hostname: ["93.184.216.34"] if hostname == "shop.example.com" else [])

    result = subdomains.discover_subdomains("example.com", timeout_seconds=0.1, max_candidates=20)

    assert result.complete is False
    assert result.sources["crtsh"].status == "failed"
    assert result.sources["crtsh"].error_type == "provider_error"
    assert "provider unavailable" in (result.sources["crtsh"].error or "")
    assert any(candidate.hostname == "shop.example.com" for candidate in result.candidates)


def test_passive_source_retries_transient_timeout_and_records_attempts(monkeypatch) -> None:
    calls = 0

    def flaky_source(domain: str, timeout_seconds: float) -> set[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ReadTimeout("temporary timeout")
        return {f"api.{domain}"}

    monkeypatch.setattr(subdomains.time, "sleep", lambda seconds: None)

    outcome = subdomains._run_passive_source(flaky_source, "example.com", 0.1)

    assert outcome.hostnames == {"api.example.com"}
    assert outcome.error is None
    assert outcome.attempts == 2


def test_passive_source_timeout_has_machine_readable_error_metadata(monkeypatch) -> None:
    def timed_out_source(domain: str, timeout_seconds: float) -> set[str]:
        raise httpx.ReadTimeout("provider read timed out")

    monkeypatch.setattr(subdomains, "_certificate_transparency_hostnames", timed_out_source)
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains.time, "sleep", lambda seconds: None)

    _, statuses = subdomains._collect_passive_sources("example.com", 0.1)

    assert statuses["crtsh"].status == "failed"
    assert statuses["crtsh"].error_type == "timeout"
    assert statuses["crtsh"].attempts == 2


def test_passive_source_timings_are_measured_per_provider(monkeypatch) -> None:
    def slow_source(domain: str, timeout_seconds: float) -> set[str]:
        time.sleep(0.04)
        return {f"slow.{domain}"}

    monkeypatch.setattr(subdomains, "_certificate_transparency_hostnames", slow_source)
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout_seconds: {domain})
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout_seconds: set())

    _, statuses = subdomains._collect_passive_sources("example.com", 0.1)

    assert statuses["crtsh"].duration_ms >= 30
    assert statuses["certspotter"].duration_ms < statuses["crtsh"].duration_ms


def test_aggressive_discovery_adds_bounded_common_dns_candidates(monkeypatch) -> None:
    monkeypatch.setattr(subdomains, "_certificate_transparency_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout_seconds: set())
    monkeypatch.setattr(subdomains, "resolve_host", lambda hostname: ["93.184.216.34"] if hostname == "admin.example.com" else [])

    result = subdomains.discover_subdomains("example.com", timeout_seconds=0.1, max_candidates=100, aggressive_dns=True)

    admin = next(candidate for candidate in result.candidates if candidate.hostname == "admin.example.com")
    assert admin.source == "aggressive_dns"
    assert admin.status == "active"
    assert all(candidate.hostname != "billing.example.com" for candidate in result.candidates)
    assert result.sources["aggressive_dns"].count == 1
    assert result.total_candidates == len(subdomains.PASSIVE_PREFIXES) + 2
    assert result.aggressive_dns_enabled is True


def test_aggressive_discovery_suppresses_wildcard_dns_guesses(monkeypatch) -> None:
    monkeypatch.setattr(subdomains, "_certificate_transparency_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_certspotter_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_hackertarget_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(subdomains, "_rapiddns_hostnames", lambda domain, timeout: set())
    monkeypatch.setattr(
        subdomains,
        "resolve_host",
        lambda hostname: [] if hostname == "example.com" else ["93.184.216.34"],
    )

    result = subdomains.discover_subdomains("example.com", timeout_seconds=0.1, max_candidates=100, aggressive_dns=True)

    assert not any(candidate.source == "aggressive_dns" for candidate in result.candidates)
    assert result.sources["aggressive_dns"].status == "completed"
    assert result.sources["aggressive_dns"].error_type == "wildcard_suppressed"
    assert "Wildcard DNS" in (result.sources["aggressive_dns"].error or "")
