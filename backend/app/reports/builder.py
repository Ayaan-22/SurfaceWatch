import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.worksheet import Worksheet
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, Change, Finding, Port, Project, Report, Scan, ScanAssetResult, SecurityHeader, SslResult, Technology
from app.scanner.diagnostics import aggregate_diagnostics, classify_diagnostic
from app.scanner.report_builder import AUTHORIZED_USE_DISCLAIMER
from app.services.scan_repair import manifest_outcome, planned_stage_count, summarize_manifests


REPORT_DIR = Path("generated_reports")
_EXCEL_INVALID_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _safe_text(value: object) -> str:
    if value is None:
        return ""
    return str(value).replace("\x00", "").strip()


def _pdf_text(value: object) -> str:
    return escape(_safe_text(value))


def _excel_value(value: object):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, sort_keys=True, default=str)
    text = _EXCEL_INVALID_CHARACTERS.sub("", _safe_text(value)).strip()
    if text.startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


def _append_excel_row(sheet: Worksheet, values: list[object]) -> None:
    # Sanitize at insertion so fields introduced in future exports are covered.
    sheet.append([_excel_value(value) if isinstance(value, (str, list, dict)) else value for value in values])


def _excel_datetime(value: object):
    """Return an Excel-native UTC datetime when the value is date-like."""
    parsed = value
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return _excel_value(value)
    if not isinstance(parsed, datetime):
        return None if parsed is None else _excel_value(parsed)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _scan_result_rows(db: Session, scan: Scan) -> list[ScanAssetResult]:
    return list(
        db.scalars(
            select(ScanAssetResult)
            .where(ScanAssetResult.scan_id == scan.id)
            .order_by(ScanAssetResult.hostname.asc())
        )
    )


def _snapshot_findings(result_rows: list[ScanAssetResult]) -> list[dict]:
    findings: list[dict] = []
    for row in result_rows:
        for observation in row.finding_observations or []:
            if not isinstance(observation, dict):
                continue
            findings.append(
                {
                    **observation,
                    "asset_id": row.asset_id,
                    "asset_hostname": row.hostname,
                    "asset_ip_addresses": row.ip_addresses,
                }
            )
    return sorted(
        findings,
        key=lambda finding: (
            SEVERITY_ORDER.get(str(finding.get("severity", "info")).lower(), 99),
            str(finding.get("asset_hostname", "")),
            str(finding.get("title", "")),
        ),
    )


def _report_scan(db: Session, project: Project, report: Report) -> Scan:
    if report.scan_id is None:
        raise ValueError("Report is missing a scan_id.")
    scan = db.get(Scan, report.scan_id)
    if scan is None or scan.project_id != project.id:
        raise ValueError("Report scan does not belong to this project.")
    return scan


def _scan_date(scan: Scan):
    return scan.finished_at or scan.started_at or scan.created_at


def _percent(numerator: int, denominator: int) -> int:
    if denominator <= 0:
        return 0
    return min(100, round((numerator / denominator) * 100))


def _scan_metrics(scan: Scan, result_rows: list[ScanAssetResult]) -> dict[str, int]:
    """Use saved target evidence when present and retain counters for pre-manifest scans."""
    summary = summarize_manifests(result_rows, scan.scan_profile) if result_rows else {}

    def metric(field: str) -> int:
        return summary[field] if result_rows else getattr(scan, field)

    candidates = metric("assets_discovered")
    outcomes = metric("assets_scanned")
    resolved = metric("targets_resolved")
    assessed = metric("targets_assessed")
    statuses = Counter(row.scan_status for row in result_rows)
    return {
        "candidates": candidates,
        "outcomes": outcomes,
        "resolved": resolved,
        "unresolved": metric("targets_unresolved"),
        "assessed": assessed,
        "blocked": statuses["blocked"],
        "failed": metric("assets_failed"),
        "partial": statuses["partial"],
        "completed": statuses["completed"] if result_rows else assessed,
        "candidate_outcome_percent": _percent(outcomes, candidates),
        "check_execution_percent": metric("coverage_percent"),
        "resolution_percent": metric("resolution_percent") or _percent(resolved, candidates),
        "assessment_percent": metric("assessment_percent") or _percent(assessed, resolved),
        "checks_completed": metric("checks_completed"),
        "checks_skipped": metric("checks_skipped"),
        "checks_failed": metric("checks_failed"),
        "checks_planned": planned_stage_count(candidates, scan.scan_profile),
        "findings": metric("findings_created"),
        "risk_score": metric("risk_score"),
    }


def _group_findings_for_pdf(findings: list[dict]) -> list[dict]:
    """Collapse repeated endpoint/alias observations into remediation groups."""
    groups: dict[tuple[str, str, str, str], dict] = {}
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        category = str(finding.get("category", "Uncategorized"))
        title = str(finding.get("title", "Untitled finding"))
        recommendation = str(finding.get("recommendation") or "Review and remediate the observed control gap.")
        key = (severity, category, title, recommendation)
        group = groups.setdefault(
            key,
            {
                **finding,
                "severity": severity,
                "category": category,
                "title": title,
                "recommendation": recommendation,
                "occurrences": 0,
                "affected_assets": set(),
                "evidence_examples": [],
                "_evidence_keys": set(),
            },
        )
        group["occurrences"] += 1
        hostname = _safe_text(finding.get("asset_hostname"))
        if hostname:
            group["affected_assets"].add(hostname)
        evidence = finding.get("evidence")
        evidence_key = json.dumps(evidence, sort_keys=True, default=str) if isinstance(evidence, (dict, list)) else _safe_text(evidence)
        if evidence_key and evidence_key not in group["_evidence_keys"] and len(group["evidence_examples"]) < 3:
            group["_evidence_keys"].add(evidence_key)
            group["evidence_examples"].append(evidence)

    grouped = []
    for group in groups.values():
        group["affected_assets"] = sorted(group["affected_assets"])
        group.pop("_evidence_keys", None)
        grouped.append(group)
    return sorted(
        grouped,
        key=lambda group: (
            SEVERITY_ORDER.get(str(group.get("severity", "info")).lower(), 99),
            str(group.get("category", "")),
            str(group.get("title", "")),
        ),
    )


def _draw_pdf_footer(canvas, document) -> None:
    canvas.saveState()
    canvas.setFillColor(colors.white)
    canvas.rect(0, 0, document.pagesize[0], document.pagesize[1], fill=1, stroke=0)
    canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
    canvas.setLineWidth(0.4)
    canvas.line(document.leftMargin, 32, document.pagesize[0] - document.rightMargin, 32)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(document.leftMargin, 20, "SurfaceWatch authorized-use exposure report")
    canvas.drawRightString(
        document.pagesize[0] - document.rightMargin,
        20,
        f"Page {canvas.getPageNumber()}",
    )
    canvas.restoreState()


def build_pdf_report(db: Session, project: Project, report: Report) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    scan = _report_scan(db, project, report)
    path = REPORT_DIR / f"surfacewatch-{project.id}-{scan.id}-{report.id}.pdf"
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(path), pagesize=letter, title=f"SurfaceWatch Report - {project.company_name} - {scan.scan_profile} scan")
    result_rows = _scan_result_rows(db, scan)
    metrics = _scan_metrics(scan, result_rows)
    if result_rows:
        findings = _snapshot_findings(result_rows)
        asset_count = len(result_rows)
    else:
        legacy_findings = list(db.scalars(select(Finding).where(Finding.project_id == project.id, Finding.scan_id == scan.id)))
        findings = [
            {
                "severity": finding.severity,
                "category": finding.category,
                "title": finding.title,
                "status": finding.status,
                "asset_hostname": finding.asset_hostname,
                "asset_ip_addresses": [finding.asset.ip_address] if finding.asset and finding.asset.ip_address else [],
                "description": finding.description,
                "evidence": finding.evidence,
                "business_impact": finding.business_impact,
                "recommendation": finding.recommendation,
            }
            for finding in legacy_findings
        ]
        findings.sort(key=lambda finding: SEVERITY_ORDER.get(str(finding["severity"]).lower(), 99))
        asset_count = len(list(db.scalars(select(Asset.id).where(Asset.project_id == project.id, Asset.scan_id == scan.id))))

    finding_groups = _group_findings_for_pdf(findings)
    severity_counts = Counter(str(finding.get("severity", "info")).lower() for finding in findings)
    severity_summary = ", ".join(
        f"{severity_counts[severity]} {severity}"
        for severity in ("critical", "high", "medium", "low", "info")
        if severity_counts[severity]
    ) or "no findings"

    story = [
        Paragraph("SurfaceWatch Exposure Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Project: {_pdf_text(project.company_name)}", styles["Heading2"]),
        Paragraph(f"Domain: {_pdf_text(project.main_domain)}", styles["Normal"]),
        Paragraph(f"Scan: {_pdf_text(scan.scan_profile).title()} profile on {_pdf_text(_scan_date(scan))}", styles["Normal"]),
        Paragraph(f"Scan ID: {_pdf_text(scan.id)}", styles["Normal"]),
        Paragraph(f"Scan risk score: {metrics['risk_score']}", styles["Normal"]),
        Paragraph(f"Scan status: {_pdf_text(scan.status)}", styles["Normal"]),
        Paragraph(
            f"Candidate outcome coverage: {metrics['candidate_outcome_percent']}% "
            f"({metrics['outcomes']}/{metrics['candidates']} candidate outcomes recorded)",
            styles["Normal"],
        ),
        Paragraph(
            f"Resolution: {metrics['resolution_percent']}% "
            f"({metrics['resolved']} resolved, {metrics['unresolved']} unresolved)",
            styles["Normal"],
        ),
        Paragraph(
            f"Assessment: {metrics['assessment_percent']}% "
            f"({metrics['assessed']}/{metrics['resolved']} resolved targets assessed)",
            styles["Normal"],
        ),
        Paragraph(
            f"Target outcomes: {metrics['completed']} complete, {metrics['partial']} partial, "
            f"{metrics['blocked']} policy-blocked, {metrics['failed']} operational failures",
            styles["Normal"],
        ),
        Paragraph(
            f"Checks: {metrics['checks_completed']}/{metrics['checks_planned']} planned stages completed, "
            f"{metrics['checks_skipped']} skipped, "
            f"{metrics['checks_failed']} incomplete/failed ({metrics['check_execution_percent']}% stage completion)",
            styles["Normal"],
        ),
        Paragraph(f"Execution attempt: {scan.attempt_count}", styles["Normal"]),
        Spacer(1, 16),
        Paragraph("Executive Summary", styles["Heading2"]),
        Paragraph(
            f"SurfaceWatch recorded {asset_count} target manifests and {len(findings)} finding observations "
            f"across {len(finding_groups)} remediation groups in the selected scan.",
            styles["Normal"],
        ),
        Paragraph(f"Severity distribution: {_pdf_text(severity_summary)}.", styles["Normal"]),
        Spacer(1, 12),
    ]

    if scan.partial_reason:
        story.extend(
            [
                Paragraph("Coverage Warning", styles["Heading2"]),
                Paragraph(_pdf_text(scan.partial_reason), styles["Normal"]),
                Spacer(1, 12),
            ]
        )
    story.append(Paragraph("Remediation Groups", styles["Heading2"]))

    finding_rows = [["Severity", "Root cause", "Affected", "Instances", "Category"]]
    for finding in finding_groups:
        affected_assets = finding.get("affected_assets", [])
        affected_preview = ", ".join(affected_assets[:3])
        if len(affected_assets) > 3:
            affected_preview = f"{affected_preview} +{len(affected_assets) - 3} more"
        finding_rows.append(
            [
                _pdf_text(finding.get("severity", "")),
                Paragraph(_pdf_text(finding.get("title", "")), styles["BodyText"]),
                Paragraph(_pdf_text(affected_preview or "No asset recorded"), styles["BodyText"]),
                finding.get("occurrences", 0),
                Paragraph(_pdf_text(finding.get("category", "")), styles["BodyText"]),
            ]
        )
    if len(finding_rows) == 1:
        finding_rows.append(["-", "No findings recorded.", "-", 0, "-"])
    finding_table = Table(finding_rows, repeatRows=1, colWidths=[52, 194, 112, 52, 86])
    finding_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172033")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.extend([finding_table, Spacer(1, 16)])
    if finding_groups:
        story.append(Paragraph("Remediation Detail", styles["Heading2"]))
        for finding in finding_groups:
            affected_assets = finding.get("affected_assets", [])
            evidence_examples = finding.get("evidence_examples", [])
            evidence_texts = [
                json.dumps(evidence, sort_keys=True, default=str)
                if isinstance(evidence, (dict, list))
                else _safe_text(evidence)
                for evidence in evidence_examples
            ]
            story.append(
                KeepTogether(
                    [
                        Paragraph(
                            f"{_pdf_text(finding.get('severity', '')).upper()} — "
                            f"{_pdf_text(finding.get('title', 'Untitled finding'))}",
                            styles["Heading3"],
                        ),
                        Paragraph(
                            f"Category: {_pdf_text(finding.get('category', ''))} | "
                            f"Instances: {finding.get('occurrences', 0)} | "
                            f"Affected targets: {len(affected_assets)}",
                            styles["Normal"],
                        ),
                        Paragraph(
                            f"Affected: {_pdf_text(', '.join(affected_assets) or 'No asset recorded.')}",
                            styles["Normal"],
                        ),
                        Paragraph(_pdf_text(finding.get("description", "")), styles["Normal"]),
                        Paragraph(
                            f"Business impact: {_pdf_text(finding.get('business_impact', 'Review the affected control and validate the organizational impact.'))}",
                            styles["Normal"],
                        ),
                        Paragraph(
                            f"Evidence examples: {_pdf_text(' | '.join(evidence_texts) or 'No additional evidence recorded.')}",
                            styles["Normal"],
                        ),
                        Paragraph(
                            f"Recommendation: {_pdf_text(finding.get('recommendation', 'Review and remediate the observed control gap.'))}",
                            styles["Normal"],
                        ),
                        Paragraph(
                            "The XLSX export retains every raw per-target observation and evidence record.",
                            styles["Normal"],
                        ),
                        Spacer(1, 8),
                    ]
                )
            )
    story.extend([Spacer(1, 8), Paragraph("Target Coverage Appendix", styles["Heading2"])])
    target_table_rows = [["Hostname", "Discovery", "Scan", "Risk", "IP addresses", "Source"]]
    if result_rows:
        for result in result_rows:
            target_table_rows.append(
                [
                    Paragraph(_pdf_text(result.hostname), styles["BodyText"]),
                    _pdf_text(result.discovery_status),
                    _pdf_text(manifest_outcome(result)),
                    _pdf_text(result.risk_level),
                    Paragraph(_pdf_text(", ".join(result.ip_addresses or [])), styles["BodyText"]),
                    Paragraph(_pdf_text(result.source), styles["BodyText"]),
                ]
            )
    else:
        for asset in db.scalars(
            select(Asset).where(Asset.project_id == project.id, Asset.scan_id == scan.id).order_by(Asset.hostname.asc())
        ):
            target_table_rows.append(
                [
                    Paragraph(_pdf_text(asset.hostname), styles["BodyText"]),
                    _pdf_text(asset.status),
                    "completed",
                    _pdf_text(asset.risk_level),
                    Paragraph(_pdf_text(asset.ip_address), styles["BodyText"]),
                    Paragraph(_pdf_text(asset.source), styles["BodyText"]),
                ]
            )
    if len(target_table_rows) == 1:
        target_table_rows.append(["-", "-", "-", "-", "No targets recorded.", "-"])
    target_table = Table(target_table_rows, repeatRows=1, colWidths=[118, 62, 55, 48, 120, 93])
    target_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172033")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.extend([target_table, Spacer(1, 16)])
    story.append(Paragraph("Authorization Disclaimer", styles["Heading2"]))
    story.append(Paragraph(AUTHORIZED_USE_DISCLAIMER, styles["Normal"]))
    doc.build(story, onFirstPage=_draw_pdf_footer, onLaterPages=_draw_pdf_footer)
    return path


def build_excel_report(db: Session, project: Project, report: Report) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    scan = _report_scan(db, project, report)
    path = REPORT_DIR / f"surfacewatch-{project.id}-{scan.id}-{report.id}.xlsx"
    workbook = Workbook()
    result_rows = _scan_result_rows(db, scan)
    metrics = _scan_metrics(scan, result_rows)

    summary = workbook.active
    summary.title = "Summary"
    _append_excel_row(summary, ["Project", project.company_name])
    _append_excel_row(summary, ["Domain", project.main_domain])
    _append_excel_row(summary, ["Scan ID", scan.id])
    _append_excel_row(summary, ["Scan Profile", scan.scan_profile])
    summary.append(["Scan Date", _excel_datetime(_scan_date(scan))])
    _append_excel_row(summary, ["Scan Status", scan.status])
    summary.append(["Scan Risk Score", metrics["risk_score"]])
    summary.append(["Candidate Outcome Coverage Percent", metrics["candidate_outcome_percent"]])
    summary.append(["Check Execution Percent", metrics["check_execution_percent"]])
    summary.append(["Candidate Hostnames Collected", metrics["candidates"]])
    summary.append(["Candidate Outcomes Recorded", metrics["outcomes"]])
    summary.append(["Targets Resolved", metrics["resolved"]])
    summary.append(["Targets Unresolved", metrics["unresolved"]])
    summary.append(["Targets Assessed", metrics["assessed"]])
    summary.append(["Resolution Percent", metrics["resolution_percent"]])
    summary.append(["Assessment Percent", metrics["assessment_percent"]])
    summary.append(["Targets Completed", metrics["completed"]])
    summary.append(["Targets Partial", metrics["partial"]])
    summary.append(["Targets Policy Blocked", metrics["blocked"]])
    summary.append(["Operational Target Failures", metrics["failed"]])
    summary.append(["Checks Completed", metrics["checks_completed"]])
    # Keep the historical workbook contract: Last Heartbeat occupies B22.
    # Additional outcome counters remain available below it.
    summary.append(["Last Heartbeat", _excel_datetime(scan.heartbeat_at)])
    summary.append(["Checks Skipped", metrics["checks_skipped"]])
    summary.append(["Check Stages Incomplete or Failed", metrics["checks_failed"]])
    summary.append(["Execution Attempt", scan.attempt_count])
    summary.append(["Partial Reason", _excel_value(scan.partial_reason)])
    summary.append(["Disclaimer", AUTHORIZED_USE_DISCLAIMER])
    summary.append(["Check Stages Planned", metrics["checks_planned"]])

    sheets = {
        "Assets": ["Hostname", "Type", "IP", "Discovery Status", "Scan Status", "Risk", "First Seen", "Last Seen"],
        "Findings": ["Severity", "Category", "Title", "Status", "Asset ID", "Hostname", "IP Addresses", "Description", "Evidence", "Business Impact", "Recommendation", "Confidence", "CVSS Score", "Owner", "SLA Due", "Last Seen", "Endpoint IP"],
        "Open Ports": ["Asset ID", "Hostname", "IP Addresses", "Port", "Protocol", "Status", "Service", "Banner", "Endpoint IP"],
        "Port Results": ["Asset ID", "Hostname", "IP Addresses", "Port", "Protocol", "Status", "Service", "Banner", "Error", "Endpoint IP"],
        "HTTP Endpoints": ["Asset ID", "Hostname", "IP Addresses", "Requested URL", "Final URL", "Status Code", "TLS Verified", "Response Time MS", "Captured Bytes", "Redirect Chain", "Error", "Error Type", "Attempts", "Policy Event", "Endpoint IP"],
        "Security Headers": ["Asset ID", "Hostname", "IP Addresses", "Header", "Present", "Value", "Risk", "Recommendation", "Endpoint", "Rule ID", "Issue", "Endpoint IP"],
        "SSL TLS": ["Asset ID", "Hostname", "IP Addresses", "Port", "Issuer", "Common Name", "Valid Until", "Days Until Expiry", "Status", "TLS Version", "Cipher", "Verified", "Error", "SANs", "Valid From", "Verification Error", "Fingerprint SHA256", "Serial Number", "Signature Algorithm", "Public Key Algorithm", "Public Key Bits", "Endpoint IP"],
        "Technologies": ["Asset ID", "Hostname", "IP Addresses", "Name", "Category", "Confidence", "Evidence", "Endpoint", "Endpoint IP"],
        "Exposure Checks": ["Asset ID", "Hostname", "IP Addresses", "Requested URL", "Final URL", "Path", "Status Code", "Content Type", "Captured Bytes", "TLS Verified", "Response Time MS", "Redirect Chain", "Error", "Error Type", "Attempts", "Policy Event", "Endpoint IP", "Wire Request Attempts"],
        "Changes": ["Asset ID", "Hostname", "IP Addresses", "Change Type", "Old Value", "New Value", "Severity", "Detected At"],
        "Target Diagnostics": ["Hostname", "Discovery Status", "Scan Status", "Source", "IP Addresses", "Checks", "Diagnostics"],
        "Diagnostics": ["Hostname", "Stage", "Kind", "Severity", "Retryable", "Target", "Error Type", "Attempts", "Policy Event", "Message", "Occurrences", "Stages", "Sample Targets"],
        "Discovery Sources": ["Source", "Status", "Records", "Duration MS", "Attempts", "Error Type", "Error"],
        "Scan Metadata": ["Scan ID", "Status", "Started", "Finished", "Attempt", "Heartbeat", "Candidate Hostnames Collected", "Candidate Outcomes Recorded", "Targets Resolved", "Targets Unresolved", "Targets Assessed", "Targets Completed", "Targets Partial", "Targets Policy Blocked", "Operational Target Failures", "Findings", "Checks Completed", "Checks Skipped", "Check Stages Incomplete or Failed", "Candidate Outcome Coverage Percent", "Check Execution Percent", "Resolution Percent", "Assessment Percent", "Risk Score", "Check Stages Planned"],
    }
    for title, headers in sheets.items():
        sheet = workbook.create_sheet(title)
        sheet.append(headers)

    project_assets = list(db.scalars(select(Asset).where(Asset.project_id == project.id)))
    asset_context = {
        asset.id: (_excel_value(asset.hostname), _excel_value(asset.ip_address))
        for asset in project_assets
    }

    if result_rows:
        for result in result_rows:
            outcome = manifest_outcome(result)
            asset_identity = [
                _excel_value(result.asset_id or result.hostname),
                _excel_value(result.hostname),
                _excel_value(", ".join(result.ip_addresses or [])),
            ]
            _append_excel_row(
                workbook["Assets"],
                [
                    _excel_value(result.hostname),
                    "domain" if result.hostname == project.main_domain else "subdomain",
                    _excel_value(", ".join(result.ip_addresses or [])),
                    result.discovery_status,
                    outcome,
                    result.risk_level,
                    _excel_datetime(result.started_at or result.created_at),
                    _excel_datetime(result.finished_at or result.updated_at),
                ]
            )
            _append_excel_row(
                workbook["Target Diagnostics"],
                [
                    _excel_value(result.hostname),
                    result.discovery_status,
                    outcome,
                    _excel_value(result.source),
                    _excel_value(result.ip_addresses),
                    _excel_value(result.checks),
                    _excel_value(aggregate_diagnostics(result.errors or [])),
                ]
            )
            for http in result.http_observations or []:
                if isinstance(http, dict):
                    inferred_http_diagnostic = classify_diagnostic(
                        "http_endpoint",
                        _safe_text(http.get("error")) or None,
                        error_type=_safe_text(http.get("error_type")) or None,
                        policy_event=_safe_text(http.get("policy_event")) or None,
                    )
                    _append_excel_row(
                        workbook["HTTP Endpoints"],
                        [
                            *asset_identity,
                            _excel_value(http.get("requested_url")),
                            _excel_value(http.get("url")),
                            http.get("status_code"),
                            http.get("tls_verified"),
                            http.get("response_time_ms"),
                            http.get("content_length"),
                            _excel_value(http.get("redirect_chain")),
                            _excel_value(http.get("error")),
                            _excel_value(http.get("error_type") or (inferred_http_diagnostic["kind"] if http.get("error") else None)),
                            http.get("attempts") or 1,
                            _excel_value(http.get("policy_event")),
                            _excel_value(http.get("ip_address")),
                        ]
                    )
            for finding in result.finding_observations or []:
                if not isinstance(finding, dict):
                    continue
                _append_excel_row(
                    workbook["Findings"],
                    [
                        _excel_value(finding.get("severity")),
                        _excel_value(finding.get("category")),
                        _excel_value(finding.get("title")),
                        _excel_value(finding.get("status", "open")),
                        _excel_value(result.asset_id or result.hostname),
                        _excel_value(result.hostname),
                        _excel_value(", ".join(result.ip_addresses or [])),
                        _excel_value(finding.get("description")),
                        _excel_value(finding.get("evidence")),
                        _excel_value(finding.get("business_impact") or finding.get("impact")),
                        _excel_value(finding.get("recommendation")),
                        _excel_value(finding.get("confidence")),
                        finding.get("cvss_score"),
                        _excel_value(finding.get("owner")),
                        _excel_datetime(finding.get("sla_due_at")),
                        _excel_datetime(finding.get("last_seen_at") or result.finished_at),
                        _excel_value(
                            finding.get("evidence", {}).get("ip_address")
                            if isinstance(finding.get("evidence"), dict)
                            else None
                        ),
                    ]
                )
            for port in result.port_observations or []:
                if isinstance(port, dict):
                    port_row = [
                        *asset_identity,
                        port.get("port"),
                        _excel_value(port.get("protocol")),
                        _excel_value(port.get("status")),
                        _excel_value(port.get("service_guess")),
                        _excel_value(port.get("banner")),
                        _excel_value(port.get("error")),
                    ]
                    _append_excel_row(workbook["Port Results"], [*port_row, _excel_value(port.get("ip_address"))])
                    if port.get("status") == "open":
                        _append_excel_row(workbook["Open Ports"], [*port_row[:-1], _excel_value(port.get("ip_address"))])
            for header in result.header_observations or []:
                if isinstance(header, dict):
                    _append_excel_row(
                        workbook["Security Headers"],
                        [
                            *asset_identity,
                            _excel_value(header.get("header_name")),
                            header.get("present"),
                            _excel_value(header.get("value")),
                            _excel_value(header.get("risk_level")),
                            _excel_value(header.get("recommendation")),
                            _excel_value(header.get("url") or header.get("requested_url")),
                            _excel_value(header.get("rule_id")),
                            header.get("issue"),
                            _excel_value(header.get("ip_address")),
                        ]
                    )
            for tls in result.tls_observations or []:
                if isinstance(tls, dict):
                    _append_excel_row(
                        workbook["SSL TLS"],
                        [
                            *asset_identity,
                            tls.get("port", 443),
                            _excel_value(tls.get("issuer")),
                            _excel_value(tls.get("subject_common_name")),
                            _excel_datetime(tls.get("valid_until")),
                            tls.get("days_until_expiry"),
                            _excel_value(tls.get("status")),
                            _excel_value(tls.get("tls_version")),
                            _excel_value(tls.get("cipher")),
                            tls.get("certificate_verified"),
                            _excel_value(tls.get("error")),
                            _excel_value(tls.get("subject_alt_names") or tls.get("san_names")),
                            _excel_datetime(tls.get("valid_from")),
                            _excel_value(tls.get("verification_error")),
                            _excel_value(tls.get("certificate_fingerprint_sha256")),
                            _excel_value(tls.get("certificate_serial_number")),
                            _excel_value(tls.get("certificate_signature_algorithm")),
                            _excel_value(tls.get("public_key_algorithm")),
                            tls.get("public_key_size"),
                            _excel_value(tls.get("ip_address")),
                        ]
                    )
            for technology in result.technology_observations or []:
                if isinstance(technology, dict):
                    _append_excel_row(
                        workbook["Technologies"],
                        [
                            *asset_identity,
                            _excel_value(technology.get("name")),
                            _excel_value(technology.get("category")),
                            technology.get("confidence"),
                            _excel_value(technology.get("evidence")),
                            _excel_value(technology.get("url") or technology.get("requested_url")),
                            _excel_value(technology.get("ip_address")),
                        ]
                    )
            for diagnostic in aggregate_diagnostics(result.errors or []):
                if isinstance(diagnostic, dict):
                    stage = diagnostic.get("stage")
                    target = diagnostic.get("target")
                    inferred = classify_diagnostic(
                        _safe_text(stage) or "scan",
                        _safe_text(diagnostic.get("error")) or None,
                        error_type=_safe_text(diagnostic.get("error_type")) or None,
                        policy_event=_safe_text(diagnostic.get("policy_event")) or None,
                    )
                    _append_excel_row(
                        workbook["Diagnostics"],
                        [
                            _excel_value(result.hostname),
                            _excel_value(stage),
                            _excel_value(diagnostic.get("kind") or inferred["kind"]),
                            _excel_value(diagnostic.get("severity") or inferred["severity"]),
                            diagnostic.get("retryable") if diagnostic.get("retryable") is not None else inferred["retryable"],
                            _excel_value(target),
                            _excel_value(diagnostic.get("error_type")),
                            diagnostic.get("attempts"),
                            _excel_value(diagnostic.get("policy_event")),
                            _excel_value(diagnostic.get("error")),
                            diagnostic.get("occurrences", 1),
                            _excel_value(diagnostic.get("stages") or ([stage] if stage else [])),
                            _excel_value(diagnostic.get("sample_targets") or ([target] if target else [])),
                        ]
                    )
            for exposure in result.exposure_observations or []:
                if isinstance(exposure, dict):
                    _append_excel_row(
                        workbook["Exposure Checks"],
                        [
                            *asset_identity,
                            _excel_value(exposure.get("requested_url")),
                            _excel_value(exposure.get("url")),
                            _excel_value(exposure.get("path")),
                            exposure.get("status_code"),
                            _excel_value(exposure.get("content_type")),
                            exposure.get("content_length"),
                            exposure.get("tls_verified"),
                            exposure.get("response_time_ms"),
                            _excel_value(exposure.get("redirect_chain")),
                            _excel_value(exposure.get("error")),
                            _excel_value(exposure.get("error_type")),
                            exposure.get("attempts"),
                            _excel_value(exposure.get("policy_event")),
                            _excel_value(exposure.get("ip_address")),
                            exposure.get("wire_requests"),
                        ]
                    )
    else:
        legacy_assets = sorted(
            (asset for asset in project_assets if asset.scan_id == scan.id),
            key=lambda asset: asset.hostname,
        )
        for asset in legacy_assets:
            _append_excel_row(workbook["Assets"], [_excel_value(asset.hostname), asset.asset_type, _excel_value(asset.ip_address), asset.status, "completed", asset.risk_level, _excel_datetime(asset.first_seen_at), _excel_datetime(asset.last_seen_at)])
        for finding in db.scalars(select(Finding).where(Finding.project_id == project.id, Finding.scan_id == scan.id).order_by(Finding.last_seen_at.desc())):
            hostname, ip_addresses = asset_context.get(finding.asset_id, ("", ""))
            _append_excel_row(
                workbook["Findings"],
                [
                    finding.severity,
                    finding.category,
                    _excel_value(finding.title),
                    finding.status,
                    finding.asset_id,
                    hostname,
                    ip_addresses,
                    _excel_value(finding.description),
                    _excel_value(finding.evidence),
                    _excel_value(finding.business_impact),
                    _excel_value(finding.recommendation),
                    _excel_value(finding.confidence),
                    finding.cvss_score,
                    _excel_value(finding.owner),
                    _excel_datetime(finding.sla_due_at),
                    _excel_datetime(finding.last_seen_at),
                    _excel_value(
                        finding.evidence.get("ip_address")
                        if isinstance(finding.evidence, dict)
                        else None
                    ),
                ]
            )
        for port in db.scalars(select(Port).where(Port.project_id == project.id, Port.scan_id == scan.id).order_by(Port.port.asc())):
            hostname, ip_addresses = asset_context.get(port.asset_id, ("", ""))
            port_row = [port.asset_id, hostname, ip_addresses, port.port, port.protocol, port.status, port.service_guess, _excel_value(port.banner)]
            _append_excel_row(workbook["Port Results"], [*port_row, "", ""])
            if port.status == "open":
                _append_excel_row(workbook["Open Ports"], [*port_row, ""])
        for header in db.scalars(select(SecurityHeader).where(SecurityHeader.project_id == project.id, SecurityHeader.scan_id == scan.id).order_by(SecurityHeader.header_name.asc())):
            hostname, ip_addresses = asset_context.get(header.asset_id, ("", ""))
            _append_excel_row(workbook["Security Headers"], [header.asset_id, hostname, ip_addresses, header.header_name, header.present, _excel_value(header.value), header.risk_level, _excel_value(header.recommendation), "", "", None, ""])
        for ssl_result in db.scalars(select(SslResult).where(SslResult.project_id == project.id, SslResult.scan_id == scan.id)):
            hostname, ip_addresses = asset_context.get(ssl_result.asset_id, ("", ""))
            _append_excel_row(
                workbook["SSL TLS"],
                [
                    ssl_result.asset_id,
                    hostname,
                    ip_addresses,
                    443,
                    _excel_value(ssl_result.issuer),
                    _excel_value(ssl_result.subject_common_name),
                    _excel_datetime(ssl_result.valid_until),
                    ssl_result.days_until_expiry,
                    ssl_result.status,
                    _excel_value((ssl_result.tls_versions or [None])[0]),
                    "",
                    "",
                    _excel_value(ssl_result.error),
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    None,
                    "",
                ]
            )
        for technology in db.scalars(select(Technology).where(Technology.project_id == project.id, Technology.scan_id == scan.id).order_by(Technology.name.asc())):
            hostname, ip_addresses = asset_context.get(technology.asset_id, ("", ""))
            _append_excel_row(workbook["Technologies"], [technology.asset_id, hostname, ip_addresses, _excel_value(technology.name), _excel_value(technology.category), technology.confidence, _excel_value(technology.evidence), "", ""])
    for change in db.scalars(select(Change).where(Change.project_id == project.id, Change.scan_id == scan.id).order_by(Change.detected_at.desc())):
        hostname, ip_addresses = asset_context.get(change.asset_id, ("", ""))
        _append_excel_row(workbook["Changes"], [change.asset_id, hostname, ip_addresses, change.change_type, _excel_value(change.old_value), _excel_value(change.new_value), change.severity, _excel_datetime(change.detected_at)])

    discovery_metadata = scan.discovery_metadata if isinstance(scan.discovery_metadata, dict) else {}
    discovery_sources = discovery_metadata.get("sources", {})
    if isinstance(discovery_sources, dict):
        for source_name, source_metadata in sorted(discovery_sources.items()):
            metadata = source_metadata if isinstance(source_metadata, dict) else {}
            _append_excel_row(
                workbook["Discovery Sources"],
                [
                    _excel_value(source_name),
                    _excel_value(metadata.get("status")),
                    metadata.get("count"),
                    metadata.get("duration_ms"),
                    metadata.get("attempts"),
                    _excel_value(metadata.get("error_type")),
                    _excel_value(metadata.get("error")),
                ]
            )
    _append_excel_row(
        workbook["Scan Metadata"],
        [
            scan.id,
            scan.status,
            _excel_datetime(scan.started_at),
            _excel_datetime(scan.finished_at),
            scan.attempt_count,
            _excel_datetime(scan.heartbeat_at),
            metrics["candidates"],
            metrics["outcomes"],
            metrics["resolved"],
            metrics["unresolved"],
            metrics["assessed"],
            metrics["completed"],
            metrics["partial"],
            metrics["blocked"],
            metrics["failed"],
            metrics["findings"],
            metrics["checks_completed"],
            metrics["checks_skipped"],
            metrics["checks_failed"],
            metrics["candidate_outcome_percent"],
            metrics["check_execution_percent"],
            metrics["resolution_percent"],
            metrics["assessment_percent"],
            metrics["risk_score"],
            metrics["checks_planned"],
        ]
    )

    header_fill = PatternFill("solid", fgColor="172033")
    header_font = Font(color="FFFFFF", bold=True)
    severity_fills = {
        "critical": PatternFill("solid", fgColor="FECACA"),
        "high": PatternFill("solid", fgColor="FED7AA"),
        "medium": PatternFill("solid", fgColor="FEF3C7"),
        "low": PatternFill("solid", fgColor="D1FAE5"),
        "info": PatternFill("solid", fgColor="DBEAFE"),
        "error": PatternFill("solid", fgColor="FECACA"),
        "warning": PatternFill("solid", fgColor="FEF3C7"),
    }
    date_headers = {"First Seen", "Last Seen", "SLA Due", "Valid From", "Valid Until", "Detected At", "Started", "Finished", "Heartbeat"}
    for sheet in workbook.worksheets:
        if sheet.title == "Summary":
            for cell in sheet["A"]:
                cell.fill = header_fill
                cell.font = header_font
            for row_number in range(1, sheet.max_row + 1):
                if sheet.cell(row=row_number, column=1).value in {"Scan Date", "Last Heartbeat"}:
                    sheet.cell(row=row_number, column=2).number_format = "yyyy-mm-dd hh:mm:ss"
        else:
            sheet.freeze_panes = "A2"
            sheet.auto_filter.ref = sheet.dimensions
            for cell in sheet[1]:
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = Alignment(vertical="top", wrap_text=True)
            header_columns = {cell.value: cell.column for cell in sheet[1]}
            for header in date_headers:
                column = header_columns.get(header)
                if column is None:
                    continue
                for row_number in range(2, sheet.max_row + 1):
                    sheet.cell(row=row_number, column=column).number_format = "yyyy-mm-dd hh:mm:ss"
            for header in ("Severity", "Risk"):
                column = header_columns.get(header)
                if column is None:
                    continue
                for row_number in range(2, sheet.max_row + 1):
                    cell = sheet.cell(row=row_number, column=column)
                    fill = severity_fills.get(_safe_text(cell.value).lower())
                    if fill:
                        cell.fill = fill
                        cell.font = Font(bold=True, color="172033")
        for row in sheet.iter_rows(min_row=2 if sheet.title != "Summary" else 1):
            for cell in row:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        for column_cells in sheet.columns:
            width = min(60, max(12, max(len(_safe_text(cell.value)) for cell in column_cells) + 2))
            sheet.column_dimensions[column_cells[0].column_letter].width = width

    workbook.save(path)
    return path
