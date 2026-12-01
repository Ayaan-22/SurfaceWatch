import json

import pytest

from app.scanner.diagnostics import aggregate_diagnostics, classify_diagnostic


@pytest.mark.parametrize(
    ("error_type", "expected_kind", "retryable", "severity"),
    [
        ("timeout", "network_timeout", True, "warning"),
        ("connection_error", "network_unreachable", True, "warning"),
        ("hostname_mismatch", "tls_validation", False, "warning"),
        ("target_unresolved", "target_unresolved", False, "info"),
        ("provider_error", "scanner_failure", False, "error"),
        ("observation", "observation", False, "info"),
    ],
)
def test_classify_diagnostic_honors_structured_error_types(
    error_type: str,
    expected_kind: str,
    retryable: bool,
    severity: str,
) -> None:
    assert classify_diagnostic("probe", "details", error_type=error_type) == {
        "kind": expected_kind,
        "retryable": retryable,
        "severity": severity,
    }


@pytest.mark.parametrize(
    ("stage", "error", "expected"),
    [
        ("http", "ReadTimeout: the read operation timed out", "network_timeout"),
        ("ports", "Connection refused by remote host", "network_unreachable"),
        ("tls", "certificate verify failed: hostname mismatch", "tls_validation"),
        ("dns_resolution", "NXDOMAIN returned for the hostname", "target_unresolved"),
        ("worker", "Unexpected exception while persisting result", "scanner_failure"),
        ("http", "HTTP 404 response observed", "observation"),
    ],
)
def test_classify_diagnostic_infers_kind_from_stable_text_rules(
    stage: str,
    error: str,
    expected: str,
) -> None:
    assert classify_diagnostic(stage, error)["kind"] == expected


def test_classify_diagnostic_marks_policy_events_as_informational() -> None:
    expected = {"kind": "policy_event", "retryable": False, "severity": "info"}

    assert classify_diagnostic("http", "Redirect not followed", policy_event=True) == expected
    assert classify_diagnostic("http", "Redirect crossed scope boundary") == expected
    assert classify_diagnostic("http", policy_event="cross_host_redirect") == expected


def test_classify_diagnostic_distinguishes_permanent_and_transient_dns_outcomes() -> None:
    permanent = classify_diagnostic("dns", "No such host")
    transient = classify_diagnostic("dns", "Temporary failure in name resolution")

    assert permanent == {"kind": "target_unresolved", "retryable": False, "severity": "info"}
    assert transient == {"kind": "network_unreachable", "retryable": True, "severity": "warning"}


def test_classify_diagnostic_allows_retryable_scanner_failures() -> None:
    result = classify_diagnostic(
        "discovery",
        "Provider returned status 503: service unavailable",
        error_type="provider_error",
    )

    assert result == {"kind": "scanner_failure", "retryable": True, "severity": "error"}


def test_classification_is_json_serializable() -> None:
    result = classify_diagnostic("headers", None)

    assert result == {"kind": "observation", "retryable": False, "severity": "info"}
    assert json.loads(json.dumps(result)) == result


def test_aggregate_diagnostics_collapses_one_tls_cause_across_probe_stages() -> None:
    fallback_error = (
        "TLS verification failed; response collected with verification disabled: "
        "certificate verify failed: Hostname mismatch, certificate is not valid for 'example.org'."
    )
    diagnostics = [
        {
            "stage": "http_endpoint",
            "error": fallback_error,
            "kind": "tls_validation",
            "retryable": False,
            "severity": "warning",
            "target": "https://example.org via 93.184.216.34",
            "error_type": "tls_verification_failed",
            "attempts": 2,
        },
        {
            "stage": "tls_observation",
            "error": "Hostname mismatch, certificate is not valid for 'example.org'.",
            "kind": "tls_validation",
            "retryable": False,
            "severity": "warning",
            "target": "example.org:443 via 93.184.216.34",
        },
        *[
            {
                "stage": "web_exposure_endpoint",
                "error": fallback_error,
                "kind": "tls_validation",
                "retryable": False,
                "severity": "warning",
                "target": f"https://example.org/{path} via 93.184.216.34",
                "error_type": "tls_verification_failed",
                "attempts": 2,
            }
            for path in (".env", "admin", "swagger.json")
        ],
    ]

    aggregated = aggregate_diagnostics(diagnostics)

    assert len(aggregated) == 1
    diagnostic = aggregated[0]
    assert diagnostic["stage"] == "tls_observation"
    assert diagnostic["error_type"] == "hostname_mismatch"
    assert diagnostic["target"] == "example.org:443 via 93.184.216.34"
    assert diagnostic["occurrences"] == 5
    assert diagnostic["attempts"] == 2
    assert diagnostic["stages"] == ["http_endpoint", "tls_observation", "web_exposure_endpoint"]
    assert len(diagnostic["sample_targets"]) == 5


def test_aggregate_diagnostics_keeps_different_tls_causes_and_ips_distinct() -> None:
    base = {
        "stage": "tls_observation",
        "kind": "tls_validation",
        "retryable": False,
        "severity": "warning",
    }
    diagnostics = [
        {
            **base,
            "error": "Hostname mismatch",
            "target": "example.org:443 via 93.184.216.34",
        },
        {
            **base,
            "error": "certificate has expired",
            "target": "example.org:443 via 93.184.216.34",
        },
        {
            **base,
            "error": "Hostname mismatch",
            "target": "example.org:443 via 93.184.216.35",
        },
    ]

    aggregated = aggregate_diagnostics(diagnostics)

    assert len(aggregated) == 3
    assert {item["error_type"] for item in aggregated} == {
        "hostname_mismatch",
        "certificate_expired",
    }


def test_aggregate_diagnostics_does_not_merge_unknown_tls_failures() -> None:
    base = {
        "stage": "web_exposure_endpoint",
        "kind": "tls_validation",
        "retryable": False,
        "severity": "warning",
        "target": "https://example.org/private via 93.184.216.34",
        "error_type": "tls_error",
    }

    aggregated = aggregate_diagnostics(
        [
            {**base, "error": "TLS alert: unsupported protocol"},
            {**base, "error": "TLS alert: bad record MAC"},
        ]
    )

    assert len(aggregated) == 2
    assert all(item["error_type"] == "tls_error" for item in aggregated)


def test_aggregate_diagnostics_is_idempotent() -> None:
    diagnostic = {
        "stage": "web_exposure_endpoint",
        "error": "certificate verify failed: hostname mismatch",
        "kind": "tls_validation",
        "retryable": False,
        "severity": "warning",
        "target": "https://example.org/.env via 93.184.216.34",
    }

    once = aggregate_diagnostics([diagnostic, diagnostic])

    assert aggregate_diagnostics(once) == once


def test_aggregate_diagnostics_groups_repeated_path_transport_failures() -> None:
    diagnostics = [
        {
            "stage": "web_exposure_endpoint",
            "error": "Server disconnected without sending a response.",
            "error_type": "network_error",
            "kind": "network_unreachable",
            "retryable": True,
            "severity": "warning",
            "target": f"https://example.org/{path} via 93.184.216.34",
        }
        for path in (".env", "admin", "swagger.json")
    ]

    aggregated = aggregate_diagnostics(diagnostics)

    assert len(aggregated) == 1
    assert aggregated[0]["occurrences"] == 3
    assert aggregated[0]["target"] == "example.org:443 via 93.184.216.34"
    assert len(aggregated[0]["sample_targets"]) == 3


def test_aggregate_diagnostics_keeps_unstructured_history_as_readable_observations() -> None:
    aggregated = aggregate_diagnostics(["Saved provider note", "Saved provider note", None, [7, "legacy"]])

    assert [item["kind"] for item in aggregated] == ["observation"] * 3
    assert [item["severity"] for item in aggregated] == ["info"] * 3
    assert aggregated[0]["error"] == "Saved provider note"
    assert aggregated[0]["occurrences"] == 2
    assert "None" in aggregated[1]["error"]
    assert "legacy" in aggregated[2]["error"]
    assert aggregate_diagnostics(aggregated) == aggregated


def test_aggregate_diagnostics_handles_malformed_historical_group_metadata() -> None:
    base = {
        "stage": "tls_observation",
        "kind": "tls_validation",
        "error": "Hostname mismatch",
        "target": "example.org:443",
        "error_type": {"legacy": "hostname_mismatch"},
    }

    aggregated = aggregate_diagnostics([
        {**base, "stages": None, "sample_targets": {"unexpected": True}},
        {**base, "stages": "http_endpoint", "sample_targets": ["https://example.org", None, 7]},
    ])

    assert len(aggregated) == 1
    assert aggregated[0]["error_type"] == "hostname_mismatch"
    assert aggregated[0]["occurrences"] == 2
    assert aggregated[0]["stages"] == ["http_endpoint", "tls_observation"]
    assert aggregated[0]["sample_targets"] == ["example.org:443", "https://example.org"]
    assert aggregate_diagnostics(aggregated) == aggregated


def test_aggregate_diagnostics_keeps_malformed_authorities_distinct() -> None:
    diagnostics = [
        {"stage": "http_endpoint", "kind": "tls_validation", "error": "Hostname mismatch", "target": target}
        for target in ("https://[::1", "https://example.org:bad", "https://example.org")
    ]

    aggregated = aggregate_diagnostics(diagnostics)

    assert [item["target"] for item in aggregated] == [
        "https://[::1",
        "https://example.org:bad",
        "example.org:443",
    ]
    assert aggregate_diagnostics(aggregated) == aggregated
