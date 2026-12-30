from django.conf import settings
from django.db import models

from accounts.models import BaseModel
from assets.models import Asset


class ScanJob(BaseModel):
    SCAN_TYPE_CHOICES = [
        ("URL_INTEL", "URL & Domain Threat Intel"),
        ("FILE_MALWARE", "File Malware Triage"),
        ("WEB_EXPOSURE", "Web, TLS & Port Exposure"),
        ("REPO_SECURITY", "Repository & Supply-Chain Security"),
    ]
    STATUS_CHOICES = [
        ("QUEUED", "Queued"),
        ("RUNNING", "Running"),
        ("COMPLETED", "Completed"),
        ("FAILED", "Failed"),
    ]
    VERDICT_CHOICES = [
        ("SAFE", "Safe"),
        ("SUSPICIOUS", "Suspicious"),
        ("VULNERABLE", "Vulnerable"),
        ("MALICIOUS", "Malicious"),
        ("UNKNOWN", "Unknown"),
    ]

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="scan_jobs",
    )
    asset = models.ForeignKey(
        Asset,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="scan_jobs",
    )
    scan_type = models.CharField(max_length=24, choices=SCAN_TYPE_CHOICES, db_index=True)
    target = models.CharField(max_length=500)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="QUEUED", db_index=True)
    verdict = models.CharField(max_length=16, choices=VERDICT_CHOICES, default="UNKNOWN", db_index=True)
    engines_used = models.JSONField(default=list, blank=True)
    summary = models.JSONField(default=dict, blank=True)
    ai_summary = models.JSONField(null=True, blank=True)
    error_message = models.TextField(blank=True, default="")
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "scan_job"
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.scan_type}] {self.target} ({self.status})"


class Finding(BaseModel):
    SEVERITY_CHOICES = [
        ("INFO", "Info"),
        ("LOW", "Low"),
        ("MEDIUM", "Medium"),
        ("HIGH", "High"),
        ("CRITICAL", "Critical"),
    ]
    STATUS_CHOICES = [
        ("OPEN", "Open"),
        ("TRIAGED", "Triaged"),
        ("FALSE_POSITIVE", "False Positive"),
        ("ACCEPTED_RISK", "Accepted Risk"),
        ("RESOLVED", "Resolved"),
    ]

    scan_job = models.ForeignKey(
        ScanJob,
        on_delete=models.CASCADE,
        related_name="findings",
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="findings",
    )
    fingerprint = models.CharField(max_length=64, db_index=True)
    scanner_engine = models.CharField(max_length=64)
    rule_id = models.CharField(max_length=128)
    category = models.CharField(max_length=64, db_index=True)
    title = models.CharField(max_length=255)
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, db_index=True)
    cvss_score = models.FloatField(null=True, blank=True)
    cwe_id = models.CharField(max_length=32, blank=True, default="")
    cve_id = models.CharField(max_length=32, blank=True, default="")
    mitre_attack_id = models.CharField(max_length=32, blank=True, default="")
    is_kev = models.BooleanField(default=False, db_index=True)
    affected_resource = models.TextField(blank=True, default="")
    description = models.TextField(blank=True, default="")
    remediation = models.TextField(blank=True, default="")
    evidence = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="OPEN", db_index=True)
    ai_triage = models.JSONField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_finding"
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.severity}] {self.title}"
