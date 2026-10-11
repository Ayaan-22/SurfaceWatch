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
- Diagnostics (normalized kind, severity, retryability, attempts, policy events, and message)
- Discovery Sources (status, record count, latency, attempts, error type, and error)
- Scan Metadata

Every generated report is tied to one selected terminal scan through `reports.scan_id`. New reports read immutable target manifests, so later rescans cannot remove historical assets, findings, ports, headers, TLS observations, or technologies.

The PDF consolidates repeated alias/endpoint observations into remediation groups so a shared edge configuration is presented as one actionable root cause. The Excel export remains the lossless evidence artifact: every per-target finding, endpoint, port, certificate, check, and diagnostic row is retained. HTTP and exposure rows include retry/error/policy metadata; TLS rows include SANs, validity, SHA-256 fingerprint, serial number, signature algorithm, and public-key details; and every endpoint-level operational sheet includes both the hostname's complete DNS set and the concrete assessed endpoint IP.

Reports use the scan-summary definitions from the API: `assets_discovered` is the admitted candidate count, while the compatibility field `assets_scanned` means terminal candidate outcomes and must not be labeled as assessed targets. `targets_resolved`, `targets_unresolved`, and `targets_assessed` are presented separately. `coverage_percent` is completed planned target stages divided by all planned stages; `resolution_percent` and `assessment_percent` report DNS and resolved-target progress independently. Completed, failed, and skipped check counters describe planned stages rather than raw observation rows.

Partial scans can be exported, but the partial reason and discovery-source health are displayed prominently. A degraded-discovery report may show 100% assessment of its resolved targets; it must not imply complete external-surface discovery. Risk is based only on observed findings, uses the highest finding severity to select its score band, and is shown next to completeness metrics rather than as evidence of completeness.

Spreadsheet cells are protected against formula injection, timestamps are stored as Excel-native UTC values with explicit formats, severity cells are visually classified, and report downloads are restricted to the configured report directory.
