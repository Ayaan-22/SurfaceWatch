from collections.abc import Iterator
import hashlib
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed, wait
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from app.scanner.dns import DnsResolutionError, DnsResolutionTimeout, resolve_host, resolve_public_host


PASSIVE_PREFIXES = ("www", "mail", "api", "app", "portal")
AGGRESSIVE_DNS_PREFIXES = (
    "admin",
    "auth",
    "beta",
    "billing",
    "blog",
    "cdn",
    "ci",
    "client",
    "cloud",
    "cms",
    "dashboard",
    "db",
    "demo",
    "dev",
    "developer",
    "docs",
    "download",
    "files",
    "ftp",
    "gateway",
    "git",
    "grafana",
    "help",
    "internal",
    "jenkins",
    "kibana",
    "legacy",
    "login",
    "m",
    "manage",
    "media",
    "monitor",
    "mx",
    "old",
    "origin",
    "partners",
    "prod",
    "proxy",
    "remote",
    "repo",
    "s3",
    "secure",
    "shop",
    "smtp",
    "stage",
    "staging",
    "static",
    "status",
    "support",
    "test",
    "uat",
    "upload",
    "vpn",
    "web",
    "webmail",
    "wiki",
)
CRT_SH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CERTSPOTTER_MAX_PAGES = 25
CERTSPOTTER_MAX_NAMES = 20_000
CERTSPOTTER_MAX_TOTAL_SECONDS = 60.0
HACKERTARGET_HOSTSEARCH_URL = "https://api.hackertarget.com/hostsearch/"
RAPIDDNS_URL = "https://rapiddns.io/subdomain/{domain}"
PASSIVE_SOURCE_MAX_ATTEMPTS = 2
PASSIVE_SOURCE_RETRY_BACKOFF_SECONDS = 0.05
MAX_DNS_RESOLUTION_CONCURRENCY = 32

PassiveSource = Callable[[str, float], set[str]]


@dataclass(frozen=True)
class SubdomainCandidate:
    hostname: str
    ip_addresses: list[str]
    source: str
    status: str


@dataclass(frozen=True)
class DiscoverySourceStatus:
    status: str
    count: int
    duration_ms: int
    error: str | None = None
    error_type: str | None = None
    attempts: int = 1


@dataclass(frozen=True)
class _PassiveSourceOutcome:
    hostnames: set[str]
    duration_ms: int
    attempts: int
    error: Exception | None = None


class CertSpotterPaginationError(RuntimeError):
    """A pagination failure that retains the verified names collected so far."""

    def __init__(self, message: str, hostnames: set[str]) -> None:
        super().__init__(message)
        self.hostnames = frozenset(hostnames)


class CertSpotterPaginationLimitError(CertSpotterPaginationError):
    """Raised when a configured CertSpotter safety bound is reached."""


@dataclass(frozen=True)
class DiscoveryResult:
    candidates: list[SubdomainCandidate]
    sources: dict[str, DiscoverySourceStatus]
    total_candidates: int
    truncated: bool
    aggressive_dns_enabled: bool
    public_dns_enabled: bool = False

    @property
    def complete(self) -> bool:
        return not self.truncated and all(source.status == "completed" for source in self.sources.values())

    def metadata(self) -> dict:
        return {
            "sources": {name: asdict(source) for name, source in self.sources.items()},
            "total_candidates": self.total_candidates,
            "returned_candidates": len(self.candidates),
            "truncated": self.truncated,
            "complete": self.complete,
            "aggressive_dns_enabled": self.aggressive_dns_enabled,
            "public_dns_enabled": self.public_dns_enabled,
        }


class _TableCellParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._in_cell = False
        self.values: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "td":
            self._in_cell = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "td":
            self._in_cell = False

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            value = data.strip()
            if value:
                self.values.append(value)


def _seed_hostnames(domain: str, aggressive_dns: bool = False) -> set[str]:
    normalized = domain.strip().lower().rstrip(".")
    prefixes = [*PASSIVE_PREFIXES, *(AGGRESSIVE_DNS_PREFIXES if aggressive_dns else ())]
    return {normalized, *(f"{prefix}.{normalized}" for prefix in prefixes)}


def _normalize_discovered_hostname(hostname: str, domain: str) -> str | None:
    normalized = hostname.strip().lower().rstrip(".")
    if normalized.startswith("*."):
        normalized = normalized[2:]
    if not normalized or "*" in normalized or " " in normalized:
        return None
    if normalized == domain or normalized.endswith(f".{domain}"):
        return normalized
    return None


def _extract_crtsh_hostnames(domain: str, rows: object) -> set[str]:
    if not isinstance(rows, list):
        return set()

    hostnames: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        values = [row.get("name_value"), row.get("common_name")]
        for value in values:
            if not isinstance(value, str):
                continue
            for raw_hostname in value.splitlines():
                hostname = _normalize_discovered_hostname(raw_hostname, domain)
                if hostname:
                    hostnames.add(hostname)
    return hostnames


def _certificate_transparency_hostnames(domain: str, timeout_seconds: float) -> set[str]:
    response = httpx.get(
        CRT_SH_URL,
        params={"q": f"%.{domain}", "output": "json"},
        timeout=timeout_seconds,
        follow_redirects=True,
    )
    response.raise_for_status()
    return _extract_crtsh_hostnames(domain, response.json())


def _extract_certspotter_hostnames(domain: str, rows: object) -> set[str]:
    if not isinstance(rows, list):
        return set()

    hostnames: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        dns_names = row.get("dns_names")
        if not isinstance(dns_names, list):
            continue
        for raw_hostname in dns_names:
            if not isinstance(raw_hostname, str):
                continue
            hostname = _normalize_discovered_hostname(raw_hostname, domain)
            if hostname:
                hostnames.add(hostname)
    return hostnames


def _split_link_header(value: str) -> list[str]:
    """Split an RFC 8288 Link field without splitting inside URI references or quotes."""
    parts: list[str] = []
    start = 0
    in_uri = False
    in_quote = False
    escaped = False
    for index, character in enumerate(value):
        if escaped:
            escaped = False
            continue
        if in_quote and character == "\\":
            escaped = True
            continue
        if character == '"' and not in_uri:
            in_quote = not in_quote
        elif character == "<" and not in_quote:
            in_uri = True
        elif character == ">" and not in_quote:
            in_uri = False
        elif character == "," and not in_uri and not in_quote:
            parts.append(value[start:index].strip())
            start = index + 1
    parts.append(value[start:].strip())
    return [part for part in parts if part]


def _next_link_targets(link_header: str) -> list[str]:
    targets: list[str] = []
    for link_value in _split_link_header(link_header):
        opening = link_value.find("<")
        closing = link_value.find(">", opening + 1)
        if opening < 0 or closing < 0:
            continue
        relations: set[str] = set()
        for parameter in link_value[closing + 1 :].split(";"):
            name, separator, raw_value = parameter.strip().partition("=")
            if separator and name.lower() == "rel":
                relations.update(
                    relation.lower()
                    for relation in raw_value.strip().strip('"').split()
                )
        if "next" in relations:
            targets.append(link_value[opening + 1 : closing].strip())
    return targets


def _certspotter_next_url(response: httpx.Response, current_url: str) -> str | None:
    link_header = response.headers.get("Link")
    if not link_header:
        return None

    raw_targets = _next_link_targets(link_header)
    distinct_targets = list(dict.fromkeys(raw_targets))
    if not distinct_targets:
        return None
    if len(distinct_targets) != 1:
        raise ValueError("CertSpotter returned multiple distinct rel=next links")

    next_url = urljoin(current_url, distinct_targets[0])
    parsed = urlsplit(next_url)
    expected = urlsplit(CERTSPOTTER_URL)
    if (
        parsed.scheme != "https"
        or parsed.hostname != expected.hostname
        or parsed.port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != expected.path
        or parsed.fragment
    ):
        raise ValueError("CertSpotter rel=next link escaped the expected HTTPS endpoint")
    return next_url


def _certspotter_hostnames(
    domain: str,
    timeout_seconds: float,
    *,
    max_pages: int = CERTSPOTTER_MAX_PAGES,
    max_names: int = CERTSPOTTER_MAX_NAMES,
) -> set[str]:
    if max_pages < 1 or max_names < 1:
        raise ValueError("CertSpotter pagination bounds must be positive")

    hostnames: set[str] = set()
    seen_urls: set[str] = set()
    started_at = time.monotonic()
    total_budget = max(timeout_seconds, min(CERTSPOTTER_MAX_TOTAL_SECONDS, timeout_seconds * 4))
    current_url = CERTSPOTTER_URL
    request_params: dict[str, str] | None = {
        "domain": domain,
        "include_subdomains": "true",
        "expand": "dns_names",
    }

    for page_number in range(1, max_pages + 1):
        remaining = total_budget - (time.monotonic() - started_at)
        if remaining <= 0:
            raise CertSpotterPaginationLimitError(
                f"CertSpotter total pagination budget reached ({total_budget:.1f}s)",
                hostnames,
            )
        request_kwargs: dict[str, object] = {"timeout": min(timeout_seconds, remaining)}
        if request_params is not None:
            request_kwargs["params"] = request_params
        try:
            response = httpx.get(current_url, **request_kwargs)
        except httpx.RequestError as exc:
            if hostnames:
                raise CertSpotterPaginationError(
                    f"CertSpotter pagination request failed after {page_number - 1} complete page(s): {exc}",
                    hostnames,
                ) from exc
            raise
        response.raise_for_status()

        page_hostnames = _extract_certspotter_hostnames(domain, response.json())
        combined = hostnames | page_hostnames
        if len(combined) > max_names:
            bounded = set(sorted(combined)[:max_names])
            raise CertSpotterPaginationLimitError(
                f"CertSpotter unique-name cap reached ({max_names}) on page {page_number}",
                bounded,
            )
        hostnames = combined

        try:
            next_url = _certspotter_next_url(response, current_url)
        except ValueError as exc:
            raise CertSpotterPaginationError(str(exc), hostnames) from exc
        if next_url is None:
            return hostnames
        if next_url in seen_urls or next_url == current_url:
            raise CertSpotterPaginationError(
                "CertSpotter pagination loop detected",
                hostnames,
            )
        if page_number == max_pages:
            raise CertSpotterPaginationLimitError(
                f"CertSpotter page cap reached ({max_pages}) while rel=next was still present",
                hostnames,
            )

        seen_urls.add(current_url)
        current_url = next_url
        request_params = None

    raise AssertionError("CertSpotter pagination loop exited unexpectedly")


def _extract_hackertarget_hostnames(domain: str, text: str) -> set[str]:
    hostnames: set[str] = set()
    for line in text.splitlines():
        raw_hostname = line.split(",", 1)[0]
        hostname = _normalize_discovered_hostname(raw_hostname, domain)
        if hostname:
            hostnames.add(hostname)
    return hostnames


def _hackertarget_hostnames(domain: str, timeout_seconds: float) -> set[str]:
    response = httpx.get(HACKERTARGET_HOSTSEARCH_URL, params={"q": domain}, timeout=timeout_seconds)
    response.raise_for_status()
    return _extract_hackertarget_hostnames(domain, response.text)


def _extract_rapiddns_hostnames(domain: str, html: str) -> set[str]:
    parser = _TableCellParser()
    parser.feed(html)

    hostnames: set[str] = set()
    for raw_value in parser.values:
        hostname = _normalize_discovered_hostname(raw_value, domain)
        if hostname:
            hostnames.add(hostname)
    return hostnames


def _rapiddns_hostnames(domain: str, timeout_seconds: float) -> set[str]:
    response = httpx.get(
        RAPIDDNS_URL.format(domain=domain),
        params={"full": "1"},
        timeout=timeout_seconds,
        follow_redirects=True,
    )
    response.raise_for_status()
    return _extract_rapiddns_hostnames(domain, response.text)


def _source_retry_backoff_seconds(failed_attempt: int) -> float:
    """Return a small deterministic backoff suitable for bounded scan work."""
    return PASSIVE_SOURCE_RETRY_BACKOFF_SECONDS * max(1, failed_attempt)


def _source_error_type(exc: Exception) -> str:
    if isinstance(exc, CertSpotterPaginationLimitError):
        return "pagination_limit"
    if isinstance(exc, CertSpotterPaginationError):
        return "pagination_error"
    if isinstance(exc, (httpx.TimeoutException, TimeoutError)):
        return "timeout"
    if isinstance(exc, httpx.HTTPStatusError):
        status_code = exc.response.status_code
        if status_code == 429:
            return "rate_limited"
        return "provider_http_error"
    if isinstance(exc, httpx.RequestError):
        return "network_error"
    return "provider_error"


def _source_error_is_retryable(exc: Exception) -> bool:
    if isinstance(exc, (httpx.TimeoutException, TimeoutError, httpx.RequestError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        status_code = exc.response.status_code
        return status_code in {408, 425, 429} or status_code >= 500
    return False


def _run_passive_source(
    source: PassiveSource,
    domain: str,
    timeout_seconds: float,
) -> _PassiveSourceOutcome:
    started_at = time.monotonic()
    attempts = 0
    while attempts < PASSIVE_SOURCE_MAX_ATTEMPTS:
        attempts += 1
        try:
            hostnames = source(domain, timeout_seconds)
            return _PassiveSourceOutcome(
                hostnames=hostnames,
                duration_ms=round((time.monotonic() - started_at) * 1000),
                attempts=attempts,
            )
        except Exception as exc:
            partial_hostnames = (
                set(exc.hostnames)
                if isinstance(exc, CertSpotterPaginationError)
                else set()
            )
            if attempts >= PASSIVE_SOURCE_MAX_ATTEMPTS or not _source_error_is_retryable(exc):
                return _PassiveSourceOutcome(
                    hostnames=partial_hostnames,
                    duration_ms=round((time.monotonic() - started_at) * 1000),
                    attempts=attempts,
                    error=exc,
                )
            time.sleep(_source_retry_backoff_seconds(attempts))

    raise AssertionError("passive source retry loop exited unexpectedly")


def _ordered_hostnames(hostnames: set[str], domain: str, max_candidates: int) -> list[str]:
    ordered = sorted(hostnames - {domain}, key=lambda hostname: (hostname.count("."), hostname))
    return [domain, *ordered][:max_candidates]


def _collect_passive_sources(
    domain: str,
    timeout_seconds: float,
) -> tuple[dict[str, set[str]], dict[str, DiscoverySourceStatus]]:
    source_functions = {
        "crtsh": _certificate_transparency_hostnames,
        "certspotter": _certspotter_hostnames,
        "hostsearch": _hackertarget_hostnames,
        "rapiddns": _rapiddns_hostnames,
    }
    results: dict[str, set[str]] = {}
    statuses: dict[str, DiscoverySourceStatus] = {}
    pool = ThreadPoolExecutor(max_workers=len(source_functions), thread_name_prefix="subdomain-source")
    submitted_at = time.monotonic()
    try:
        futures: dict[str, Future[_PassiveSourceOutcome]] = {}
        for name, source in source_functions.items():
            futures[name] = pool.submit(_run_passive_source, source, domain, timeout_seconds)
        retry_backoff_budget = sum(
            _source_retry_backoff_seconds(attempt)
            for attempt in range(1, PASSIVE_SOURCE_MAX_ATTEMPTS)
        )
        # CertSpotter has a separate total pagination budget, so its Link chain
        # cannot consume the scan-wide deadline even when a provider stalls.
        certspotter_attempt_budget = max(
            timeout_seconds,
            min(CERTSPOTTER_MAX_TOTAL_SECONDS, timeout_seconds * 4),
        )
        source_budget = (
            max(0.0, certspotter_attempt_budget)
            * PASSIVE_SOURCE_MAX_ATTEMPTS
            + retry_backoff_budget
            + 1
        )
        done, _ = wait(tuple(futures.values()), timeout=source_budget)
        for name, future in futures.items():
            if future not in done:
                future.cancel()
                results[name] = set()
                statuses[name] = DiscoverySourceStatus(
                    status="failed",
                    count=0,
                    duration_ms=round((time.monotonic() - submitted_at) * 1000),
                    error=f"TimeoutError: source exceeded {source_budget:.2f}s retry budget",
                    error_type="timeout",
                    attempts=PASSIVE_SOURCE_MAX_ATTEMPTS,
                )
                continue
            outcome = future.result()
            if outcome.error is None:
                results[name] = outcome.hostnames
                statuses[name] = DiscoverySourceStatus(
                    status="completed",
                    count=len(outcome.hostnames),
                    duration_ms=outcome.duration_ms,
                    attempts=outcome.attempts,
                )
            else:
                results[name] = outcome.hostnames
                statuses[name] = DiscoverySourceStatus(
                    status="failed",
                    count=len(outcome.hostnames),
                    duration_ms=outcome.duration_ms,
                    error=f"{type(outcome.error).__name__}: {str(outcome.error)[:300]}",
                    error_type=_source_error_type(outcome.error),
                    attempts=outcome.attempts,
                )
        return results, statuses
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _passive_source_hostnames(domain: str, timeout_seconds: float) -> tuple[set[str], set[str], set[str], set[str]]:
    """Compatibility wrapper for callers that only need source hostname sets."""
    results, _ = _collect_passive_sources(domain, timeout_seconds)
    return results["crtsh"], results["certspotter"], results["hostsearch"], results["rapiddns"]


def _resolve_candidates(
    hostnames: list[str],
    concurrency: int = 20,
    *,
    public_dns_enabled: bool = False,
    public_dns_nameservers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
    public_dns_timeout_seconds: float = 3.0,
) -> tuple[dict[str, list[str]], dict[str, Exception], dict[str, dict[str, object]]]:
    if not hostnames:
        return {}, {}, {}
    resolved: dict[str, list[str]] = {}
    failures: dict[str, Exception] = {}
    views: dict[str, dict[str, object]] = {}

    def resolve_candidate(hostname: str) -> tuple[list[str], dict[str, object], Exception | None]:
        system_addresses: list[str] = []
        public_addresses: list[str] = []
        public_complete: bool | None = None
        public_errors: dict[str, str] = {}
        error_messages: list[str] = []
        try:
            system_addresses = resolve_host(hostname)
        except Exception as exc:
            error_messages.append(f"system: {type(exc).__name__}: {exc}")
        if public_dns_enabled:
            try:
                public_resolution = resolve_public_host(
                    hostname,
                    timeout=public_dns_timeout_seconds,
                    nameservers=public_dns_nameservers,
                )
                public_addresses = public_resolution.addresses
                public_complete = public_resolution.complete
                public_errors = public_resolution.errors
                if public_errors:
                    error_messages.append(
                        "public: "
                        + "; ".join(
                            f"{record_type}: {error}"
                            for record_type, error in sorted(public_errors.items())
                        )
                    )
                elif not public_complete:
                    error_messages.append("public: resolver did not complete")
            except (OSError, ValueError) as exc:
                public_complete = False
                public_errors = {"resolver": f"{type(exc).__name__}: {exc}"}
                error_messages.append(f"public: {type(exc).__name__}: {exc}")
        combined = sorted(dict.fromkeys([*system_addresses, *public_addresses]))
        view = {
            "system_addresses": list(system_addresses),
            "public_addresses": list(public_addresses),
            "public_complete": public_complete,
            "public_errors": dict(public_errors),
        }
        failure = DnsResolutionError("; ".join(error_messages)) if error_messages else None
        return combined, view, failure

    max_workers = max(1, min(concurrency, len(hostnames), MAX_DNS_RESOLUTION_CONCURRENCY))
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="candidate-dns") as pool:
        future_to_hostname = {pool.submit(resolve_candidate, hostname): hostname for hostname in hostnames}
        for future in as_completed(future_to_hostname):
            hostname = future_to_hostname[future]
            try:
                addresses, view, failure = future.result()
                resolved[hostname] = addresses
                views[hostname] = view
                if failure is not None:
                    failures[hostname] = failure
            except Exception as exc:
                resolved[hostname] = []
                views[hostname] = {
                    "system_addresses": [],
                    "public_addresses": [],
                    "public_complete": False if public_dns_enabled else None,
                    "public_errors": {"resolver": f"{type(exc).__name__}: {exc}"},
                }
                failures[hostname] = exc
    return resolved, failures, views


def discover_subdomains(
    domain: str,
    timeout_seconds: float = 5.0,
    max_candidates: int = 250,
    aggressive_dns: bool = False,
    resolution_concurrency: int = 20,
    public_dns_enabled: bool = False,
    public_dns_nameservers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
    public_dns_timeout_seconds: float = 3.0,
) -> DiscoveryResult:
    normalized_domain = domain.strip().lower().rstrip(".")
    seed_hostnames = _seed_hostnames(normalized_domain, aggressive_dns=aggressive_dns)
    source_results, source_statuses = _collect_passive_sources(normalized_domain, timeout_seconds)
    crtsh_hostnames = source_results["crtsh"]
    certspotter_hostnames = source_results["certspotter"]
    hackertarget_hostnames = source_results["hostsearch"]
    rapiddns_hostnames = source_results["rapiddns"]
    certificate_hostnames = crtsh_hostnames | certspotter_hostnames
    external_hostnames = certificate_hostnames | hackertarget_hostnames | rapiddns_hostnames
    all_hostnames = seed_hostnames | external_hostnames

    seed_order = [normalized_domain]
    seed_order.extend(
        f"{prefix}.{normalized_domain}"
        for prefix in [*PASSIVE_PREFIXES, *(AGGRESSIVE_DNS_PREFIXES if aggressive_dns else ())]
    )
    seed_order = list(dict.fromkeys(hostname for hostname in seed_order if hostname in all_hostnames))
    external_order = sorted(external_hostnames - {normalized_domain}, key=lambda hostname: (hostname.count("."), hostname))
    seed_only_order = [hostname for hostname in seed_order if hostname != normalized_domain and hostname not in external_hostnames]

    # Resolve provider-backed evidence before speculative DNS seeds. This keeps a
    # large wordlist from evicting externally observed assets from the live-host window.
    resolution_limit = min(2000, max((max_candidates * 4) + 1, len(seed_order)))
    wildcard_probes = [
        f"sw-{hashlib.sha256(f'{normalized_domain}:{index}'.encode()).hexdigest()[:14]}.{normalized_domain}"
        for index in range(2)
    ] if aggressive_dns else []
    resolution_order = [normalized_domain, *external_order, *seed_only_order, *wildcard_probes][:resolution_limit]
    resolution_started = time.monotonic()
    resolved, resolution_failures, resolution_views = _resolve_candidates(
        resolution_order,
        concurrency=resolution_concurrency,
        public_dns_enabled=public_dns_enabled and aggressive_dns,
        public_dns_nameservers=public_dns_nameservers,
        public_dns_timeout_seconds=public_dns_timeout_seconds,
    )
    resolution_duration_ms = round((time.monotonic() - resolution_started) * 1000)
    source_statuses["dns_resolution"] = DiscoverySourceStatus(
        status="failed" if resolution_failures else "completed",
        count=sum(1 for addresses in resolved.values() if addresses),
        duration_ms=resolution_duration_ms,
        error=(
            f"{len(resolution_failures)} DNS lookup(s) were inconclusive; examples: "
            + "; ".join(
                f"{hostname}: {str(error)[:120]}"
                for hostname, error in sorted(resolution_failures.items())[:3]
            )
            if resolution_failures
            else None
        ),
        error_type=(
            "timeout"
            if resolution_failures
            and all(isinstance(error, DnsResolutionTimeout) for error in resolution_failures.values())
            else "resolver_error"
            if resolution_failures
            else None
        ),
    )

    aggressive_hostnames = {
        f"{prefix}.{normalized_domain}" for prefix in AGGRESSIVE_DNS_PREFIXES
    } if aggressive_dns else set()
    passive_seed_hostnames = {f"{prefix}.{normalized_domain}" for prefix in PASSIVE_PREFIXES}
    resolved_external = [hostname for hostname in external_order if resolved.get(hostname)]
    unresolved_external = [hostname for hostname in external_order if not resolved.get(hostname)]
    resolved_passive_seeds = sorted(hostname for hostname in passive_seed_hostnames if resolved.get(hostname))
    unresolved_passive_seeds = sorted(hostname for hostname in passive_seed_hostnames if not resolved.get(hostname))
    wildcard_view = "public_addresses" if public_dns_enabled and aggressive_dns else "system_addresses"
    wildcard_probe_answers = [
        tuple(resolution_views.get(hostname, {}).get(wildcard_view, []))
        for hostname in wildcard_probes
    ]
    wildcard_signatures = {signature for signature in wildcard_probe_answers if signature}
    wildcard_signature = (
        next(iter(wildcard_signatures))
        if len(wildcard_signatures) == 1
        and wildcard_probe_answers
        and all(wildcard_probe_answers)
        else None
    )
    wildcard_inconclusive = bool(wildcard_signatures) and wildcard_signature is None
    resolved_aggressive_seeds = sorted(
        hostname
        for hostname in aggressive_hostnames - passive_seed_hostnames - external_hostnames
        if resolution_views.get(hostname, {}).get(wildcard_view)
        and not wildcard_inconclusive
        and tuple(resolution_views[hostname][wildcard_view]) != wildcard_signature
    )
    if aggressive_dns:
        wildcard_error = None
        wildcard_error_type = None
        if wildcard_inconclusive:
            wildcard_error = (
                "Wildcard DNS probes returned inconsistent answers; speculative candidates were suppressed "
                "because wildcard safety could not be established."
            )
            wildcard_error_type = "wildcard_inconclusive"
        elif wildcard_signature is not None:
            wildcard_error = "Wildcard DNS detected; matching synthetic candidates were suppressed."
            wildcard_error_type = "wildcard_suppressed"
        source_statuses["aggressive_dns"] = DiscoverySourceStatus(
            status="completed",
            count=len(resolved_aggressive_seeds),
            duration_ms=resolution_duration_ms,
            error=wildcard_error,
            error_type=wildcard_error_type,
        )

    admitted = {
        normalized_domain,
        *external_hostnames,
        *passive_seed_hostnames,
        *resolved_aggressive_seeds,
    }
    selected = list(
        dict.fromkeys(
            [
                normalized_domain,
                *resolved_external,
                *resolved_passive_seeds,
                *resolved_aggressive_seeds,
                *unresolved_external,
                *unresolved_passive_seeds,
            ]
        )
    )[:max_candidates]

    candidates: list[SubdomainCandidate] = []
    for hostname in selected:
        ips = resolved.get(hostname, [])
        if hostname in certificate_hostnames:
            source = "certificate_transparency"
        elif hostname in hackertarget_hostnames:
            source = "hostsearch"
        elif hostname in rapiddns_hostnames:
            source = "rapiddns"
        elif hostname in aggressive_hostnames:
            source = "aggressive_dns"
        else:
            source = "passive_seed_dns"
        candidates.append(
            SubdomainCandidate(
                hostname=hostname,
                ip_addresses=ips,
                source=source,
                status="active" if ips else "unknown",
            )
        )

    return DiscoveryResult(
        candidates=candidates,
        sources=source_statuses,
        total_candidates=len(admitted),
        truncated=len(admitted) > len(candidates),
        aggressive_dns_enabled=aggressive_dns,
        public_dns_enabled=public_dns_enabled and aggressive_dns,
    )


def iter_passive_seed_discovery(
    domain: str,
    timeout_seconds: float = 5.0,
    max_candidates: int = 250,
    aggressive_dns: bool = False,
) -> Iterator[SubdomainCandidate]:
    yield from discover_subdomains(
        domain,
        timeout_seconds,
        max_candidates,
        aggressive_dns=aggressive_dns,
    ).candidates


def passive_seed_discovery(
    domain: str,
    timeout_seconds: float = 5.0,
    max_candidates: int = 250,
    aggressive_dns: bool = False,
) -> list[SubdomainCandidate]:
    return list(iter_passive_seed_discovery(domain, timeout_seconds, max_candidates, aggressive_dns=aggressive_dns))
