from django.db import models


class ThreatIndicator(models.Model):
    INDICATOR_TYPE_CHOICES = [
        ("URL", "URL"),
        ("DOMAIN", "Domain"),
        ("IP", "IP Address"),
        ("SHA256", "File SHA-256"),
        ("CVE", "Known Exploited CVE"),
    ]
    SOURCE_CHOICES = [
        ("URLHAUS", "abuse.ch URLhaus"),
        ("THREATFOX", "abuse.ch ThreatFox"),
        ("OPENPHISH", "OpenPhish Community"),
        ("CISA_KEV", "CISA KEV"),
        ("BUILTIN", "Built-in Baseline"),
        ("CUSTOM", "Custom"),
    ]
    SEVERITY_CHOICES = [
        ("LOW", "Low"),
        ("MEDIUM", "Medium"),
        ("HIGH", "High"),
        ("CRITICAL", "Critical"),
    ]

    indicator_type = models.CharField(max_length=16, choices=INDICATOR_TYPE_CHOICES, db_index=True)
    value = models.CharField(max_length=1024, db_index=True)
    source = models.CharField(max_length=24, choices=SOURCE_CHOICES, db_index=True)
    threat_type = models.CharField(max_length=120, blank=True, default="")
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default="HIGH")
    confidence = models.PositiveSmallIntegerField(default=80)
    metadata = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "threat_indicator"
        constraints = [
            models.UniqueConstraint(
                fields=["indicator_type", "value", "source"],
                name="uniq_indicator_type_value_source",
            )
        ]
        indexes = [
            models.Index(fields=["indicator_type", "value"]),
        ]
        ordering = ["-last_seen"]

    def __str__(self):
        return f"[{self.source}] {self.indicator_type}:{self.value[:64]}"


class FeedSyncRun(models.Model):
    STATUS_CHOICES = [
        ("RUNNING", "Running"),
        ("COMPLETED", "Completed"),
        ("FAILED", "Failed"),
    ]

    source = models.CharField(max_length=32, db_index=True)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="RUNNING")
    records_ingested = models.PositiveIntegerField(default=0)
    error_message = models.TextField(blank=True, default="")
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "threat_feed_sync_run"
        ordering = ["-started_at"]

    def __str__(self):
        return f"{self.source} ({self.status}: {self.records_ingested})"
