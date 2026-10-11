# Scanner Design

SurfaceWatch uses authorization-focused scanning with two profiles: conservative default monitoring and explicit aggressive assessment.

## Principles

- Multi-source passive discovery for both profiles, with bounded common-name DNS enrichment only in explicitly authorized aggressive mode.
- Strict default port list for safe monitoring.
- Expanded service coverage for explicit aggressive scans.
- Short network timeouts and bounded scan duration.
- Bounded target, port, HTTP, and exposure-probe concurrency.
- No exploitation, brute force, credential testing, destructive payloads, or bypass attempts.
- One host failure must not fail the whole scan.
- Every planned target receives an immutable manifest, including negative, blocked, skipped, failed, and partial outcomes.
- Provider failures, caps, and timeouts mark discovery as degraded; module failures reduce planned-stage coverage. Neither condition is silently treated as complete.
- Passive-provider evidence is prioritized ahead of speculative DNS names; wildcard-matching aggressive guesses are suppressed, while DNS timeout/resolver failures remain distinct from definitive no-record answers.
- Atomic per-project claims, worker ownership tokens, attempts, and heartbeats prevent duplicate execution and make stale-worker recovery observable.

## Scan Profiles

- `safe`: passive seed discovery, HTTP/HTTPS probing, TLS checks, security header analysis, technology fingerprinting, and a limited public-service port list.
- `aggressive`: all safe checks, higher asset discovery ceiling, bounded common subdomain DNS enrichment, broader TCP service coverage, alternate web-port probing, and safe HTTP GET probes for common secret, backup, VCS, API-documentation, metrics, profiling, and diagnostic exposures.

## Modules

- `subdomains.py`: parallel CT/public-source discovery, bounded retry, secure CertSpotter Link pagination, source-health telemetry, live-host prioritization, cap reporting, and aggressive DNS candidates.
- `dns.py`: DNS resolution helpers.
- `http_probe.py`: root and confirmed alternate-port reachability, one bounded retry for transient transport failures, bounded response previews, latency/redirect metadata, IP pinning, and same-host redirect enforcement.
- `ssl_checker.py`: certificate metadata, invalid-chain recovery, expiry/self-signed/hostname classification, negotiated TLS version, cipher details, SHA-256 fingerprint, serial number, signature algorithm, and public-key metadata.
- `diagnostics.py`: deterministic scanner/network/TLS/policy/unresolved classification with severity and retryability.
- `headers.py`: canonical missing/weak header rules, CSP/HSTS validation, CORS, cookie flags, and information-exposure checks.
- `ports.py`: concurrent bounded TCP connect checks and safe banner reads for server-first text services. The orchestrator shares one in-flight/result cache entry per IP, port set, timeout and concurrency configuration within a scan, then maps the observations to each hostname alias.
- `web_exposure.py`: concurrent aggressive-mode checks for common secret, backup, source-control, manifest, API documentation, and diagnostic exposures.
- `tech_fingerprint.py`: evidence-based technology signals.
- `risk_engine.py`: score normalization and risk levels.
- `change_detector.py`: change classification.
- `report_builder.py`: immutable scan-scoped PDF remediation groups and lossless Excel evidence with coverage/source warnings.
- `scheduler.py`: atomic due-job dispatch and autonomous scheduler loop.

## Completeness Contract

A scan is `completed` only when discovery sources did not fail, the discovery result was not capped, all target manifests reached a terminal outcome, and no scanner module failed. Otherwise the scan is `partial`, with `partial_reason`, source metadata, target errors, and all completed observations retained. A provider failure or cap is a degraded-discovery condition even if every resolved target was assessed.

Summary counters have deliberately separate meanings:

- `assets_discovered` counts candidate hostnames admitted to the scan; it does not assert reachability.
- `assets_scanned` is retained for API compatibility and counts terminal candidate manifests, including unresolved, blocked and failed outcomes.
- `targets_resolved` counts candidates with at least one A or AAAA address, including policy-blocked addresses; `targets_unresolved` counts candidates without one; `targets_assessed` counts resolved targets that reached a completed or partial assessment.
- `checks_completed`, `checks_failed`, and `checks_skipped` count planned target-stage outcomes. A normal negative network observation completes its stage, while scanner execution errors fail it and downstream stages that cannot run are skipped.
- `coverage_percent` is completed planned target stages divided by `assets_discovered * planned_stages`. Safe scans plan four stages (DNS, ports, HTTP and TLS); aggressive scans plan those stages plus exposure checks.
- `resolution_percent` is `targets_resolved / assets_discovered`; `assessment_percent` is `targets_assessed / targets_resolved`. A zero denominator produces zero.

The shared-IP TCP cache lasts only for one scan execution. Each hostname is resolved through both the worker's system DNS view and explicit public recursive resolvers. Public/global answers from either view are assessed; local-only non-public answers are preserved as split-horizon policy evidence and are never connected to unless internal targets were explicitly enabled. Per-target DNS checks retain both address sets and resolver completeness so a local VPN or hosts-file override cannot silently hide the external service.

Each hostname is assessed across its deterministically ordered public addresses with Host/SNI preserved, and every port, HTTP, TLS, header, technology and exposure observation retains its concrete endpoint IP. Aliases reuse identical port observations. `MAX_RESOLVED_IPS_PER_ASSET` (default 8) and `MAX_EXPOSURE_REQUESTS_PER_ASSET` (default 120) bound fan-out; exposure capacity is shared fairly across assessed IPs instead of being consumed by the first address. Every omitted address/path is listed in checks and policy diagnostics and makes the result partial instead of disappearing. Aggressive scans use `AGGRESSIVE_MAX_SCAN_DURATION_SECONDS` (default 1800) while each asset retains its own deadline.

Only a successful current assessment adds an asset to the seen inventory. A clean scan marks previously open findings on fully assessed assets as `not_observed`; partial/degraded scans never auto-retire findings, and recurrence reopens the same fingerprint.

## Risk Calibration

Risk is derived from observed finding severities and is never a coverage signal. The highest recognized severity selects the score band: info `0-5`, low `5-20`, medium `25-50`, high `55-75`, and critical `80-100`; no recognized findings produce score `0`. Weighted finding volume contributes a logarithmic, capped bonus within the selected band. Repeated low or medium observations therefore cannot elevate a scan into a higher-severity band.

Canonical asset/finding lifecycle rows may move forward over time; historical reports and scan detail views read the immutable `scan_asset_results` manifest instead.
