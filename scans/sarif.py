"""
SARIF 2.1.0 and Printable HTML Security Report Generators.
"""

from __future__ import annotations

import html
from typing import Any

from .models import ScanJob

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def export_scan_sarif(scan: ScanJob) -> dict[str, Any]:
    findings = list(scan.findings.all())
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "help": {"text": f.remediation or "Review finding and apply remediation."},
                "properties": {
                    "category": f.category,
                    "cwe": f.cwe_id,
                    "cve": f.cve_id,
                    "mitre_attack": f.mitre_attack_id,
                    "security-severity": str(f.cvss_score or 5.0),
                },
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.description}"},
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.affected_resource or scan.target}
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "cvss_score": f.cvss_score,
                    "is_kev": f.is_kev,
                    "status": f.status,
                    "scanner_engine": f.scanner_engine,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "IDS Open-Source Security Platform",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": scan.status == "COMPLETED",
                        "startTimeUtc": scan.started_at.isoformat() if scan.started_at else None,
                        "endTimeUtc": scan.completed_at.isoformat() if scan.completed_at else None,
                    }
                ],
                "results": results,
            }
        ],
    }


def export_scan_html_report(scan: ScanJob) -> str:
    findings = list(scan.findings.all())
    esc = html.escape

    rows_html = []
    for f in findings:
        kev_badge = '<span class="badge kev">CISA KEV</span>' if f.is_kev else ""
        rows_html.append(
            f"""
            <tr>
              <td><span class="badge sev-{esc(f.severity.lower())}">{esc(f.severity)}</span> {kev_badge}</td>
              <td><strong>{esc(f.title)}</strong><div class="muted">{esc(f.rule_id)} · {esc(f.cwe_id or f.cve_id or f.category)}</div></td>
              <td><code>{esc(f.affected_resource)}</code></td>
              <td>{f.cvss_score if f.cvss_score is not None else "-"}</td>
              <td>{esc(f.remediation or f.description)}</td>
            </tr>
            """
        )

    table_body = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="5" style="text-align:center;color:#64748b;">No security findings detected.</td></tr>'
    )

    ai_block = ""
    if scan.ai_summary and isinstance(scan.ai_summary, dict):
        summary_text = esc(str(scan.ai_summary.get("executive_summary", "")))
        if summary_text:
            ai_block = f"""
            <section class="card">
              <h2>AI Executive Summary</h2>
              <p>{summary_text}</p>
            </section>
            """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Security Assessment Report #{scan.id}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; background: #f8fafc; }}
  .header {{ background: #0f172a; color: #fff; padding: 24px 28px; border-radius: 12px; margin-bottom: 24px; }}
  .header h1 {{ margin: 0 0 8px 0; font-size: 22px; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 20px; font-size: 13px; color: #cbd5e1; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef9c3; color: #854d0e; }}
  .sev-low {{ background: #dbeafe; color: #1e40af; }}
  .sev-info {{ background: #f1f5f9; color: #475569; }}
  .kev {{ background: #7f1d1d; color: #fff; margin-left: 4px; }}
  .muted {{ color: #64748b; font-size: 12px; margin-top: 3px; }}
  code {{ font-size: 12px; word-break: break-all; }}
  @media print {{ body {{ background: #fff; margin: 12px; }} }}
</style>
</head>
<body>
  <div class="header">
    <h1>Security Assessment Report — #{scan.id}</h1>
    <div class="meta">
      <span><strong>Target:</strong> {esc(scan.target)}</span>
      <span><strong>Scan Type:</strong> {esc(scan.scan_type)}</span>
      <span><strong>Verdict:</strong> {esc(scan.verdict)}</span>
      <span><strong>Status:</strong> {esc(scan.status)}</span>
      <span><strong>Engines:</strong> {esc(", ".join(scan.engines_used or []))}</span>
      <span><strong>Duration:</strong> {scan.duration_ms or 0} ms</span>
    </div>
  </div>
  {ai_block}
  <section class="card">
    <h2>Findings ({len(findings)})</h2>
    <table>
      <thead>
        <tr><th>Severity</th><th>Finding</th><th>Resource</th><th>CVSS</th><th>Remediation</th></tr>
      </thead>
      <tbody>{table_body}</tbody>
    </table>
  </section>
</body>
</html>
"""
