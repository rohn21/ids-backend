from rest_framework import serializers

from .models import FeedSyncRun, ThreatIndicator


class ThreatIndicatorSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatIndicator
        fields = [
            "id",
            "indicator_type",
            "value",
            "source",
            "threat_type",
            "severity",
            "confidence",
            "metadata",
            "is_active",
            "first_seen",
            "last_seen",
        ]
        read_only_fields = ["id", "first_seen", "last_seen"]


class FeedSyncRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = FeedSyncRun
        fields = [
            "id",
            "source",
            "status",
            "records_ingested",
            "error_message",
            "started_at",
            "completed_at",
        ]
        read_only_fields = fields
