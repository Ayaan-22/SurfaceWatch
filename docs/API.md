# API

Base path: `/api/v1`

## Auth

- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/logout`
- `GET /auth/me`

## Projects

- `GET /projects`
- `POST /projects`
- `GET /projects/{project_id}`
- `PATCH /projects/{project_id}`
- `DELETE /projects/{project_id}`
- `GET /projects/{project_id}/dashboard`

Project creation requires `authorization_confirmed=true`. Domains are normalized, validated, and checked against internal-target rules before persistence.

## Scans

- `POST /projects/{project_id}/scans`
- `GET /projects/{project_id}/scans`
- `GET /scans/{scan_id}`
- `GET /scans/{scan_id}/results`
- `GET /scans/{scan_id}/logs`
- `GET /scans/{scan_id}/changes`
- `POST /scans/{scan_id}/cancel`
- `POST /scans/{scan_id}/retry`

Manual scans are queued for an exactly-once runner. Development can use the inline runner; production uses the database-backed worker. A project cannot have overlapping active scans. Authorization is revalidated when queued work begins, including retries and scheduled scans.

`GET /scans/{scan_id}/results` returns immutable per-target manifests containing DNS addresses, check outcomes, HTTP, TLS, port, header, technology and exposure observations, finding snapshots, and diagnostics in the compatibility `errors` array. New diagnostics include `stage`, `kind`, `severity`, `retryable`, and `error`, plus `target`, `error_type`, `attempts`, or `policy_event` when applicable. HTTP observations retain the same retry/error/policy metadata. Scan summaries expose candidate, resolution, assessment and planned-stage counters alongside discovery-source health and a partial reason. Terminal statuses are `completed`, `partial`, `cancelled`, and `failed`; incomplete work is never relabeled as a successful completion.

### Scan Summary Semantics

- `assets_discovered`: candidate hostnames admitted to the scan after normalization and the profile cap. It is not a count of confirmed live assets.
- `assets_scanned`: compatibility field for candidate manifests with a terminal outcome, including unresolved, blocked and failed outcomes. New clients should use `targets_assessed` for network-assessed targets.
- `targets_resolved`: candidates that produced at least one A or AAAA address, including addresses later blocked by scope policy.
- `targets_unresolved`: candidates that completed DNS processing without an A or AAAA address.
- `targets_assessed`: resolved targets that proceeded through the assessment pipeline and produced a completed or partial assessment manifest. Policy-blocked targets are excluded.
- `checks_completed`, `checks_failed`, `checks_skipped`: compatibility counters for planned target stages, not counts of individual ports, endpoints or observations. A valid negative result completes a stage; an execution error fails it; a configured safety cap marks it `limited`; and an inapplicable downstream stage is skipped. The `checks_failed` compatibility counter includes both incomplete limited stages and hard failures, while each manifest retains the exact status and policy metadata.
- `assets_failed` counts hard failed or timed-out target executions. Targets intentionally blocked by public-scope policy remain distinguishable through their per-target `scan_status=blocked` manifest and are not mislabeled as scanner failures.
- Per-target DNS check metadata records system and public resolver address views, the public resolver set/completeness, excluded non-public answers, and the exact public addresses selected for assessment.
- `coverage_percent`: completed planned target stages divided by all planned target stages for admitted candidates. The safe profile plans DNS, ports, HTTP and TLS; aggressive scans additionally plan exposure checks. Failed and skipped stages remain visible and are not counted as completed.
- `resolution_percent`: `targets_resolved / assets_discovered`.
- `assessment_percent`: `targets_assessed / targets_resolved`.

A provider failure, timeout or discovery cap creates a degraded-discovery condition: the terminal scan status is `partial`, and `partial_reason` plus `discovery_metadata` identify the source gaps. This is independent of assessment completion, so a scan can have 100% assessment of resolved targets while discovery remains degraded. Percentage fields are zero when their denominator is zero.

Discovery-source metadata includes status, retained result count, duration, attempts, machine-readable error type, and error text. CertSpotter pagination follows only validated same-origin HTTPS continuation links and reports page/name/time caps as degraded coverage while preserving names collected from completed pages.

Per-endpoint observations include `ip_address`. When a hostname resolves beyond the configured address cap, DNS checks retain `assessed_ips` and `unassessed_ips`, and the scan records an explicit policy diagnostic. Cancelling a queued/running scan atomically terminalizes unfinished manifests so result lists do not remain permanently pending.

Risk scores describe observed findings, not scan completeness. The highest recognized finding severity selects the maximum score band: info `0-5`, low `5-20`, medium `25-50`, high `55-75`, and critical `80-100`; no recognized findings produce score `0`. Finding volume adds a logarithmic, capped increase within that band, so duplicate lower-severity observations cannot promote a scan above its highest finding severity.

## Assets And Findings

- `GET /projects/{project_id}/assets`
- `GET /projects/{project_id}/findings`
- `GET /projects/{project_id}/changes`
- `GET /assets/{asset_id}`
- `GET /findings/{finding_id}`
- `PATCH /findings/{finding_id}/status`
- `GET /findings/{finding_id}/notes`
- `POST /findings/{finding_id}/notes`

Finding statuses are `open`, `accepted_risk`, `fixed`, `false_positive`, and `not_observed`. The scanner assigns `not_observed` only after a clean reassessment of the affected asset; recurrence reopens the stable finding fingerprint.

## Scheduled Jobs

- `GET /projects/{project_id}/schedule`
- `PATCH /projects/{project_id}/schedule`
- `POST /scheduled-jobs/run-due` admin only

The production scheduler service enqueues due jobs autonomously. The admin endpoint uses the same atomic dispatcher for manual operations.

## Audit Logs

- `GET /audit-logs` admin only

## Planned Phase 3-5 APIs

- Email/webhook notification settings
- Team and organization administration
