import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from queue import Empty, Queue
import socket
from threading import Thread

import dns.exception as dns_exception
import dns.resolver as dns_resolver


class DnsResolutionError(OSError):
    """Raised when a resolver fails without a definitive no-record answer."""


class DnsResolutionTimeout(DnsResolutionError, TimeoutError):
    """Raised when the bounded resolver call does not finish in time."""


@dataclass(frozen=True)
class PublicDnsResolution:
    """Bounded external DNS views with per-resolver provenance."""

    addresses: list[str]
    complete: bool
    errors: dict[str, str]
    nameservers: tuple[str, ...]
    responses: dict[str, dict[str, dict[str, object]]] = field(default_factory=dict)
    consensus: bool = True


def _lookup_host(hostname: str) -> list[str]:
    results = socket.getaddrinfo(
        hostname,
        None,
        socket.AF_UNSPEC,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
    )
    return sorted({result[-1][0] for result in results})


def resolve_host(hostname: str, timeout: float = 3.0) -> list[str]:
    """Resolve a hostname without making queue time consume its DNS timeout.

    Candidate discovery already bounds the number of callers. A short-lived daemon
    thread gives each caller its own timeout window and avoids the old shared pool,
    where requests could expire while still waiting behind unrelated lookups.
    """

    result_queue: Queue[list[str] | BaseException] = Queue(maxsize=1)

    def run_lookup() -> None:
        try:
            result_queue.put_nowait(_lookup_host(hostname))
        except socket.gaierror as exc:
            definitive_no_record_codes = {
                value
                for value in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None))
                if value is not None
            }
            if exc.errno in definitive_no_record_codes:
                result_queue.put_nowait([])
            else:
                result_queue.put_nowait(DnsResolutionError(str(exc)))
        except OSError as exc:
            result_queue.put_nowait(DnsResolutionError(str(exc)))

    Thread(target=run_lookup, name="dns-lookup", daemon=True).start()
    try:
        result = result_queue.get(timeout=max(0.0, timeout))
    except Empty:
        raise DnsResolutionTimeout(f"DNS lookup for {hostname} exceeded {timeout:.2f}s") from None
    if isinstance(result, BaseException):
        raise result
    return result


def _query_public_record(
    hostname: str,
    record_type: str,
    nameserver: str,
    timeout: float,
) -> list[str]:
    resolver = dns_resolver.Resolver(configure=False)
    resolver.nameservers = [nameserver]
    resolver.timeout = max(0.1, min(timeout, 2.0))
    resolver.lifetime = max(0.1, timeout)
    resolver.retry_servfail = True
    answer = resolver.resolve(hostname, record_type, search=False)
    return [str(item).rstrip(".") for item in answer]


def resolve_public_host(
    hostname: str,
    timeout: float = 3.0,
    nameservers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
) -> PublicDnsResolution:
    """Resolve A and AAAA through explicit public recursive resolvers.

    This deliberately bypasses local hosts files and split-horizon resolver
    configuration. The system view is still collected separately by
    :func:`resolve_host`, allowing the orchestrator to report divergence while
    probing only globally routable addresses.
    """
    if not nameservers:
        raise ValueError("At least one public DNS nameserver is required.")

    configured_nameservers = tuple(dict.fromkeys(nameservers))
    addresses: set[str] = set()
    errors: dict[str, str] = {}
    responses: dict[str, dict[str, dict[str, object]]] = {
        nameserver: {} for nameserver in configured_nameservers
    }
    query_count = len(configured_nameservers) * 2
    with ThreadPoolExecutor(max_workers=min(query_count, 8), thread_name_prefix="public-dns") as pool:
        future_queries = {
            pool.submit(_query_public_record, hostname, record_type, nameserver, timeout): (
                nameserver,
                record_type,
            )
            for nameserver in configured_nameservers
            for record_type in ("A", "AAAA")
        }
        for future in as_completed(future_queries):
            nameserver, record_type = future_queries[future]
            try:
                record_addresses = sorted(dict.fromkeys(future.result()))
                addresses.update(record_addresses)
                responses[nameserver][record_type] = {
                    "status": "completed",
                    "addresses": record_addresses,
                }
            except (dns_resolver.NXDOMAIN, dns_resolver.NoAnswer):
                # A definitive negative answer is a completed DNS outcome.
                responses[nameserver][record_type] = {
                    "status": "no_answer",
                    "addresses": [],
                }
            except (dns_resolver.LifetimeTimeout, dns_exception.Timeout) as exc:
                error = f"timeout: {exc}"
                errors[f"{nameserver}/{record_type}"] = error
                responses[nameserver][record_type] = {
                    "status": "failed",
                    "addresses": [],
                    "error": error,
                }
            except (dns_resolver.NoNameservers, dns_exception.DNSException, OSError, ValueError) as exc:
                error = f"{type(exc).__name__}: {exc}"
                errors[f"{nameserver}/{record_type}"] = error
                responses[nameserver][record_type] = {
                    "status": "failed",
                    "addresses": [],
                    "error": error,
                }

    consensus = True
    for record_type in ("A", "AAAA"):
        definitive_answers = {
            tuple(response.get("addresses", []))
            for nameserver in configured_nameservers
            if (response := responses[nameserver].get(record_type, {})).get("status")
            in {"completed", "no_answer"}
        }
        if len(definitive_answers) > 1:
            consensus = False
            errors[f"consensus/{record_type}"] = (
                f"Public resolvers returned inconsistent {record_type} answers for {hostname}."
            )

    ordered = sorted(
        addresses,
        key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))),
    )
    return PublicDnsResolution(
        addresses=ordered,
        complete=not errors,
        errors=errors,
        nameservers=configured_nameservers,
        responses=responses,
        consensus=consensus,
    )


def is_public_ip_address(value: str) -> bool:
    try:
        ip_address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip_address.is_global


def unsafe_ip_addresses(ip_addresses: list[str]) -> list[str]:
    return [ip_address for ip_address in ip_addresses if not is_public_ip_address(ip_address)]


def resolution_is_public(ip_addresses: list[str]) -> bool:
    return bool(ip_addresses) and not unsafe_ip_addresses(ip_addresses)
