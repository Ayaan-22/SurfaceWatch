# Report Format

## PDF

- Cover page
- Project name and domain
- Selected scan profile and date
- Selected scan ID
- Executive summary
- Scan risk score with observed severity distribution
- Candidate resolution, resolved-target assessment, and planned-stage coverage
- Completed, failed, and skipped stage counts
- Discovery-source health and degraded-discovery warning when applicable
- Asset summary
- Findings summary by severity
- Remediation groups in severity order, with affected-target and occurrence counts
- Grouped root-cause detail with business impact, bounded evidence examples, and recommendations
- Complete target coverage appendix and scan metadata
- Authorized-use disclaimer

## Excel

Sheets:

- Summary
- Assets
- Findings
- Open Ports
- Port Results (including closed, filtered, unreachable, and error outcomes)
- HTTP Endpoints
- Security Headers
- SSL/TLS
- Technologies
- Exposure Checks
- Changes
- Target Diagnostics
- Diagnostics (normalized kind, severity, retryability, policy events, occurrence count, contributing stages, and sample targets)
- Discovery Sources (status, record count, latency, attempts, error type, and error)
- Scan Metadata

Every generated report is tied to one selected terminal scan through `reports.scan_id`. New reports read immutable target manifests, so later rescans cannot remove historical assets, findings, ports, headers, TLS observations, or technologies.

The PDF consolidates repeated alias and endpoint observations into remediation groups. The Excel export retains per-target findings and endpoint evidence and groups recurring diagnostics with occurrence counts. HTTP and exposure rows include retry, error, and policy metadata. Exposure rows include recorded outbound request attempts, covering retries, redirects, and TLS fallback when used. Older records can leave this count blank. TLS rows include SANs, validity, SHA-256 fingerprint, serial number, signature algorithm, and public-key details. Endpoint sheets include DNS addresses and the assessed endpoint IP.

Reports use the scan-summary rules from the API. When available, the saved target records provide the counts and risk score directly at export time. `assets_discovered` counts admitted candidates, and `assets_scanned` counts terminal candidate outcomes. `targets_resolved`, `targets_unresolved`, and `targets_assessed` are presented separately. `coverage_percent` is the number of completed stages divided by the planned stage count. `resolution_percent` and `assessment_percent` report DNS and resolved-target progress independently.

Partial scans can be exported, but the partial reason and discovery-source health are displayed prominently. A degraded-discovery report may show 100% assessment of its resolved targets; it must not imply complete external-surface discovery. Risk is based only on observed findings, uses the highest finding severity to select its score band, and is shown next to completeness metrics rather than as evidence of completeness.

Spreadsheet cells are protected against formula injection, timestamps are stored as Excel-native UTC values with explicit formats, severity cells are visually classified, and report downloads are restricted to the configured report directory.
