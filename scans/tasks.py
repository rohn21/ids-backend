from __future__ import annotations

import logging
import time
from typing import Any

from celery import shared_task
from django.utils import timezone

from scanners.registry import get_scanner

from .models import Finding, ScanJob

logger = logging.getLogger(__name__)


def run_scan_job_sync(scan_job_id: int, options: dict[str, Any] | None = None) -> ScanJob:
    scan = ScanJob.objects.select_related("owner", "asset").get(pk=scan_job_id)
    scan.status = "RUNNING"
    scan.started_at = timezone.now()
    scan.error_message = ""
    scan.save(update_fields=["status", "started_at", "error_message"])

    start_mono = time.monotonic()
    try:
        scanner = get_scanner(scan.scan_type)
        result = scanner.run(scan.target, options=options or {})

        finding_objs = [
            Finding(
                scan_job=scan,
                owner=scan.owner,
                fingerprint=f.fingerprint,
                scanner_engine=f.scanner_engine,
                rule_id=f.rule_id,
                category=f.category,
                title=f.title[:255],
                severity=f.severity,
                cvss_score=f.cvss_score,
                cwe_id=f.cwe_id[:32],
                cve_id=f.cve_id[:32],
                mitre_attack_id=f.mitre_attack_id[:32],
                is_kev=f.is_kev,
                affected_resource=f.affected_resource,
                description=f.description,
                remediation=f.remediation,
                evidence=f.evidence,
            )
            for f in result.findings
        ]
        if finding_objs:
            Finding.objects.bulk_create(finding_objs)

        scan.status = "COMPLETED"
        scan.verdict = result.verdict
        scan.engines_used = result.engines_used
        scan.summary = result.summary
        scan.completed_at = timezone.now()
        scan.duration_ms = int((time.monotonic() - start_mono) * 1000)
        scan.save(
            update_fields=[
                "status",
                "verdict",
                "engines_used",
                "summary",
                "completed_at",
                "duration_ms",
            ]
        )
    except Exception as exc:
        logger.exception("ScanJob %s failed: %s", scan_job_id, exc)
        scan.status = "FAILED"
        scan.verdict = "UNKNOWN"
        scan.error_message = str(exc)[:2000]
        scan.completed_at = timezone.now()
        scan.duration_ms = int((time.monotonic() - start_mono) * 1000)
        scan.save(
            update_fields=["status", "verdict", "error_message", "completed_at", "duration_ms"]
        )
    return scan


@shared_task(name="scans.tasks.execute_scan_job")
def execute_scan_job(scan_job_id: int, options: dict[str, Any] | None = None) -> dict[str, Any]:
    scan = run_scan_job_sync(scan_job_id, options=options)
    return {"scan_id": scan.id, "status": scan.status, "verdict": scan.verdict}
