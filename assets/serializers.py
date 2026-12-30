from rest_framework import serializers

from .models import Asset
from .policy import TargetPolicyError, validate_git_repo_url, validate_network_target


class AssetSerializer(serializers.ModelSerializer):
    hostname = serializers.ReadOnlyField()
    dns_txt_record_name = serializers.ReadOnlyField()
    well_known_url = serializers.ReadOnlyField()
    owner_username = serializers.CharField(source="owner.username", read_only=True)

    class Meta:
        model = Asset
        fields = [
            "id",
            "owner",
            "owner_username",
            "name",
            "asset_type",
            "target",
            "hostname",
            "criticality",
            "verification_token",
            "verification_method",
            "is_verified",
            "verified_at",
            "dns_txt_record_name",
            "well_known_url",
            "notes",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "owner",
            "owner_username",
            "verification_token",
            "verification_method",
            "is_verified",
            "verified_at",
            "created_at",
            "updated_at",
        ]

    def validate(self, attrs):
        asset_type = attrs.get("asset_type", getattr(self.instance, "asset_type", "URL"))
        target = attrs.get("target", getattr(self.instance, "target", ""))
        try:
            if asset_type == "GIT_REPO":
                attrs["target"] = validate_git_repo_url(target)
            else:
                validated = validate_network_target(target, allow_private=False, resolve_dns=False)
                attrs["target"] = (
                    validated.hostname if asset_type in {"DOMAIN", "IP"} else validated.normalized_target
                )
        except TargetPolicyError as exc:
            raise serializers.ValidationError({"target": str(exc)}) from exc
        return attrs
