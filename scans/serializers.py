from rest_framework import serializers

from .models import Finding, ScanJob


class FindingSerializer(serializers.ModelSerializer):
    scan_target = serializers.CharField(source="scan_job.target", read_only=True)
    scan_type = serializers.CharField(source="scan_job.scan_type", read_only=True)

    class Meta:
        model = Finding
        fields = [
            "id",
            "scan_job",
            "scan_target",
            "scan_type",
            "fingerprint",
            "scanner_engine",
            "rule_id",
            "category",
            "title",
            "severity",
            "cvss_score",
            "cwe_id",
            "cve_id",
            "mitre_attack_id",
            "is_kev",
            "affected_resource",
            "description",
            "remediation",
            "evidence",
            "status",
            "ai_triage",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "scan_job",
            "fingerprint",
            "scanner_engine",
            "rule_id",
            "category",
            "title",
            "severity",
            "cvss_score",
            "cwe_id",
            "cve_id",
            "mitre_attack_id",
            "is_kev",
            "affected_resource",
            "description",
            "remediation",
            "evidence",
            "ai_triage",
            "created_at",
            "updated_at",
        ]


class ScanJobListSerializer(serializers.ModelSerializer):
    owner_username = serializers.CharField(source="owner.username", read_only=True)
    findings_count = serializers.IntegerField(source="findings.count", read_only=True)

    class Meta:
        model = ScanJob
        fields = [
            "id",
            "owner",
            "owner_username",
            "asset",
            "scan_type",
            "target",
            "status",
            "verdict",
            "engines_used",
            "findings_count",
            "duration_ms",
            "error_message",
            "started_at",
            "completed_at",
            "created_at",
        ]


class ScanJobDetailSerializer(ScanJobListSerializer):
    findings = FindingSerializer(many=True, read_only=True)

    class Meta(ScanJobListSerializer.Meta):
        fields = [*ScanJobListSerializer.Meta.fields, "summary", "ai_summary", "findings"]


class ScanJobCreateSerializer(serializers.Serializer):
    scan_type = serializers.ChoiceField(choices=ScanJob.SCAN_TYPE_CHOICES)
    target = serializers.CharField(required=False, allow_blank=True, max_length=500)
    asset_id = serializers.IntegerField(required=False, allow_null=True)
    uploaded_file = serializers.FileField(required=False, allow_null=True)
