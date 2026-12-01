"""Deterministic classification for persisted scanner diagnostics.

The scanner records observations from several layers.  Keeping the classifier
pure makes those records consistently queryable without coupling persistence or
UI concerns to exception classes from individual scanner modules.
"""

from collections.abc import Iterable
from typing import Literal, TypedDict
from urllib.parse import urlsplit


DiagnosticKind = Literal[
    "scanner_failure",
    "network_timeout",
    "network_unreachable",
    "tls_validation",
    "policy_event",
    "target_unresolved",
    "observation",
]
DiagnosticSeverity = Literal["error", "warning", "info"]


class DiagnosticClassification(TypedDict):
    kind: DiagnosticKind
    retryable: bool
    severity: DiagnosticSeverity


_ERROR_TYPE_KINDS: dict[str, DiagnosticKind] = {
    "scanner_failure": "scanner_failure",
    "internal_error": "scanner_failure",
    "provider_error": "scanner_failure",
    "parser_error": "scanner_failure",
    "worker_error": "scanner_failure",
    "exception": "scanner_failure",
    "timeout": "network_timeout",
    "read_timeout": "network_timeout",
    "connect_timeout": "network_timeout",
    "network_timeout": "network_timeout",
    "deadline_exceeded": "network_timeout",
    "network_unreachable": "network_unreachable",
    "network_error": "network_unreachable",
    "connection_error": "network_unreachable",
    "connect_error": "network_unreachable",
    "dns_error": "network_unreachable",
    "tls_validation": "tls_validation",
    "tls_verification_failed": "tls_validation",
    "tls_error": "tls_validation",
    "ssl_error": "tls_validation",
    "certificate_error": "tls_validation",
    "hostname_mismatch": "tls_validation",
    "policy_event": "policy_event",
    "scope_policy": "policy_event",
    "out_of_scope_redirect": "policy_event",
    "redirect_limit_exceeded": "policy_event",
    "cross_host_redirect_not_followed": "policy_event",
    "target_unresolved": "target_unresolved",
    "unresolved": "target_unresolved",
    "nxdomain": "target_unresolved",
    "observation": "observation",
}

_RESOLUTION_STAGES = {
    "dns",
    "dns_resolution",
    "resolve",
    "resolution",
    "target_resolution",
}

_POLICY_MARKERS = (
    "blocked by policy",
    "out of scope",
    "out-of-scope",
    "redirect policy",
    "scope boundary",
    "scope policy",
)
_TIMEOUT_MARKERS = (
    "timed out",
    "timeout",
    "deadline exceeded",
    "operation expired",
)
_PERMANENT_RESOLUTION_MARKERS = (
    "nxdomain",
    "no such host",
    "non-existent domain",
    "nonexistent domain",
    "name or service not known",
    "nodename nor servname provided",
)
_UNRESOLVED_MARKERS = (
    "could not resolve",
    "failed to resolve",
    "hostname unresolved",
    "no current a or aaaa resolution",
    "no address records",
    "no dns records",
    "target unresolved",
    *_PERMANENT_RESOLUTION_MARKERS,
)
_NETWORK_MARKERS = (
    "connection refused",
    "connection reset",
    "connection aborted",
    "host is unreachable",
    "host unreachable",
    "network is unreachable",
    "network unreachable",
    "no route to host",
    "temporary failure in name resolution",
    "getaddrinfo failed",
    "remote end closed connection",
)
_TLS_MARKERS = (
    "certificate verify failed",
    "certificate verification failed",
    "hostname mismatch",
    "doesn't match",
    "does not match",
    "self signed certificate",
    "self-signed certificate",
    "certificate has expired",
    "certificate expired",
    "certificate is not yet valid",
    "unable to get local issuer certificate",
    "unknown ca",
    "tls handshake",
    "ssl handshake",
    "ssl error",
    "tls error",
)
_SCANNER_FAILURE_MARKERS = (
    "assertionerror",
    "keyerror",
    "traceback (most recent call last)",
    "unexpected exception",
    "internal scanner error",
    "invalid response schema",
    "parser failed",
    "worker crashed",
)
_RETRYABLE_SCANNER_MARKERS = (
    "temporarily unavailable",
    "rate limit",
    "too many requests",
    "status 429",
    "status 502",
    "status 503",
    "status 504",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
    "worker lost",
)

_DEFAULT_ATTRIBUTES: dict[DiagnosticKind, tuple[bool, DiagnosticSeverity]] = {
    "scanner_failure": (False, "error"),
    "network_timeout": (True, "warning"),
    "network_unreachable": (True, "warning"),
    "tls_validation": (False, "warning"),
    "policy_event": (False, "info"),
    # A definitive no-record answer is an expected negative discovery outcome,
    # not an operational warning. Transient resolver failures are classified
    # separately as retryable network diagnostics.
    "target_unresolved": (False, "info"),
    "observation": (False, "info"),
}


def _normalize(value: str | None) -> str:
    return " ".join((value or "").strip().lower().replace("-", "_").split())


def _contains_any(value: str, markers: tuple[str, ...]) -> bool:
    return any(marker in value for marker in markers)


def _classification(kind: DiagnosticKind, error_text: str) -> DiagnosticClassification:
    retryable, severity = _DEFAULT_ATTRIBUTES[kind]

    if kind == "scanner_failure" and _contains_any(error_text, _RETRYABLE_SCANNER_MARKERS):
        retryable = True

    return {"kind": kind, "retryable": retryable, "severity": severity}


def classify_diagnostic(
    stage: str,
    error: str | None = None,
    *,
    error_type: str | None = None,
    policy_event: bool | str | None = None,
) -> DiagnosticClassification:
    """Classify one diagnostic without inspecting external state.

    Explicit structured fields take precedence over string inference.  A
    non-empty textual ``policy_event`` is treated the same as ``True`` so a
    caller may pass either a persisted event label or a Boolean flag.
    """

    normalized_stage = _normalize(stage)
    normalized_error = _normalize(error).replace("_", "-")
    normalized_error_type = _normalize(error_type)

    if policy_event is True or (isinstance(policy_event, str) and policy_event.strip()):
        return _classification("policy_event", normalized_error)

    explicit_kind = _ERROR_TYPE_KINDS.get(normalized_error_type)
    if explicit_kind is not None:
        return _classification(explicit_kind, normalized_error)

    if _contains_any(normalized_error, _POLICY_MARKERS):
        return _classification("policy_event", normalized_error)
    if _contains_any(normalized_error, _TIMEOUT_MARKERS):
        return _classification("network_timeout", normalized_error)
    if _contains_any(normalized_error, _UNRESOLVED_MARKERS):
        return _classification("target_unresolved", normalized_error)
    if _contains_any(normalized_error, _NETWORK_MARKERS):
        return _classification("network_unreachable", normalized_error)
    if _contains_any(normalized_error, _TLS_MARKERS):
        return _classification("tls_validation", normalized_error)
    if _contains_any(normalized_error, _SCANNER_FAILURE_MARKERS):
        return _classification("scanner_failure", normalized_error)

    if normalized_stage in _RESOLUTION_STAGES and normalized_error:
        return _classification("target_unresolved", normalized_error)

    return _classification("observation", normalized_error)


_TLS_CAUSE_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("hostname_mismatch", ("hostname mismatch", "not valid for", "does not match", "doesn't match")),
    ("certificate_expired", ("certificate has expired", "certificate expired")),
    ("certificate_not_yet_valid", ("certificate is not yet valid", "not yet valid")),
    ("self_signed_certificate", ("self signed certificate", "self-signed certificate")),
    ("certificate_revoked", ("certificate revoked",)),
    ("untrusted_certificate", ("unable to get local issuer", "unknown ca", "untrusted")),
    ("tls_handshake_failed", ("tls handshake", "ssl handshake")),
)
_GENERIC_TLS_ERROR_TYPES = {
    "certificate_error",
    "ssl_error",
    "tls_error",
    "tls_validation",
    "tls_verification_failed",
}
_TLS_STAGE_PRIORITY = {
    "tls_observation": 0,
    "http_endpoint": 1,
    "web_exposure_endpoint": 2,
}


def _fingerprint_text(value: object | None) -> str:
    return " ".join(str(value or "").strip().lower().replace("_", " ").replace("-", " ").split())


def _tls_cause(diagnostic: dict) -> str:
    error = _fingerprint_text(diagnostic.get("error"))
    for cause, markers in _TLS_CAUSE_MARKERS:
        if any(marker in error for marker in markers):
            return cause

    error_type = _normalize(str(diagnostic.get("error_type") or ""))
    if error_type and error_type not in _GENERIC_TLS_ERROR_TYPES:
        return error_type
    if error:
        wrapper = "tls verification failed; response collected with verification disabled: "
        underlying_error = error.removeprefix(wrapper)
        return f"{error_type or 'tls_validation'}:{underlying_error}"
    return error_type or "tls_validation"


def _canonical_endpoint_target(target: object | None) -> str:
    """Reduce a probe URL to its network authority while retaining the pinned IP."""
    raw_target = str(target or "").strip()
    endpoint, separator, via = raw_target.partition(" via ")
    authority = endpoint
    if "://" in endpoint:
        try:
            parsed = urlsplit(endpoint)
            if parsed.hostname:
                port = parsed.port
                if port is None:
                    port = 443 if parsed.scheme.lower() == "https" else 80
                authority = f"{parsed.hostname.lower()}:{port}"
        except ValueError:
            # Keep historical malformed authorities readable and avoid
            # grouping them with a different, valid endpoint.
            pass
    else:
        authority = endpoint.rstrip("/").lower()
    if separator and via.strip():
        return f"{authority} via {via.strip().lower()}"
    return authority


def _diagnostic_fingerprint(diagnostic: dict) -> tuple[str, ...]:
    kind = str(diagnostic.get("kind") or "observation")
    if kind == "tls_validation":
        return (
            "tls_validation",
            _tls_cause(diagnostic),
            _canonical_endpoint_target(diagnostic.get("target")),
        )
    if kind in {"network_timeout", "network_unreachable"} and str(diagnostic.get("stage")) in {
        "http_endpoint",
        "web_exposure_endpoint",
    }:
        return (
            "transport",
            kind,
            _normalize(str(diagnostic.get("error_type") or "")),
            _fingerprint_text(diagnostic.get("error")),
            _canonical_endpoint_target(diagnostic.get("target")),
        )
    return (
        "exact",
        str(diagnostic.get("stage") or "scan"),
        kind,
        _normalize(str(diagnostic.get("error_type") or "")),
        _normalize(str(diagnostic.get("policy_event") or "")),
        _fingerprint_text(diagnostic.get("error")),
        _fingerprint_text(diagnostic.get("target")),
    )


def _historical_diagnostic(source: object) -> dict:
    if isinstance(source, dict) and source:
        return dict(source)
    if isinstance(source, str) and source.strip():
        message = source.strip()
    else:
        message = f"Unstructured stored diagnostic: {source!r}"
    return {"stage": "scan", "error": message, **_classification("observation", "")}


def _diagnostic_strings(value: object) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def aggregate_diagnostics(
    diagnostics: Iterable[object],
    *,
    max_sample_targets: int = 5,
) -> list[dict]:
    """Collapse repeated operational causes without discarding raw observations.

    Aggressive path probes can repeat one transport problem for every requested
    path.  Diagnostics are an operational summary, so TLS failures are grouped
    by certificate cause plus network authority/IP.  HTTP, TLS, and exposure
    observations remain untouched and retain the full per-request evidence.
    Other diagnostics are only collapsed when all stable fields match exactly.

    The function accepts its own output so callers may aggregate both before
    returning an in-memory result and again immediately before persistence.
    """
    grouped: dict[tuple[str, ...], dict] = {}
    metadata: dict[tuple[str, ...], dict] = {}
    order: list[tuple[str, ...]] = []

    for source in diagnostics:
        diagnostic = _historical_diagnostic(source)
        if diagnostic.get("kind") == "target_unresolved":
            # Normalize historical records created before unresolved candidates
            # were correctly treated as informational outcomes.
            diagnostic["severity"] = "info"
        fingerprint = _diagnostic_fingerprint(diagnostic)
        try:
            occurrence_count = max(1, int(diagnostic.get("occurrences") or 1))
        except (TypeError, ValueError, OverflowError):
            occurrence_count = 1
        stages = set(_diagnostic_strings(diagnostic.get("stages")))
        stages.update(_diagnostic_strings(diagnostic.get("stage")))
        targets: list[str] = []
        sample_targets = _diagnostic_strings(diagnostic.get("sample_targets"))
        target_candidates = sample_targets or _diagnostic_strings(diagnostic.get("target"))
        for candidate in target_candidates:
            if candidate not in targets:
                targets.append(candidate)
        attempts = diagnostic.get("attempts")

        if fingerprint not in grouped:
            grouped[fingerprint] = diagnostic
            metadata[fingerprint] = {
                "occurrences": occurrence_count,
                "stages": stages,
                "targets": targets,
                "attempts": attempts if isinstance(attempts, int) else None,
            }
            order.append(fingerprint)
            continue

        current = grouped[fingerprint]
        current_meta = metadata[fingerprint]
        current_meta["occurrences"] += occurrence_count
        current_meta["stages"].update(stages)
        for target in targets:
            if target not in current_meta["targets"]:
                current_meta["targets"].append(target)
        if isinstance(attempts, int):
            current_meta["attempts"] = max(current_meta["attempts"] or 0, attempts)

        if fingerprint[0] == "tls_validation":
            current_priority = _TLS_STAGE_PRIORITY.get(str(current.get("stage")), 99)
            candidate_priority = _TLS_STAGE_PRIORITY.get(str(diagnostic.get("stage")), 99)
            if candidate_priority < current_priority:
                grouped[fingerprint] = diagnostic

    result: list[dict] = []
    for fingerprint in order:
        diagnostic = dict(grouped[fingerprint])
        meta = metadata[fingerprint]
        diagnostic.pop("occurrences", None)
        diagnostic.pop("stages", None)
        diagnostic.pop("sample_targets", None)
        if meta["occurrences"] > 1:
            diagnostic["occurrences"] = meta["occurrences"]
            diagnostic["stages"] = sorted(meta["stages"])
            diagnostic["sample_targets"] = meta["targets"][: max(1, max_sample_targets)]
        if fingerprint[0] == "tls_validation":
            diagnostic["target"] = fingerprint[2]
            error_type = diagnostic.get("error_type")
            if ":" not in fingerprint[1] and (
                not isinstance(error_type, str) or not error_type or error_type in _GENERIC_TLS_ERROR_TYPES
            ):
                diagnostic["error_type"] = fingerprint[1]
        elif fingerprint[0] == "transport":
            diagnostic["target"] = fingerprint[4]
        if meta["attempts"] is not None:
            diagnostic["attempts"] = meta["attempts"]
        result.append(diagnostic)
    return result
