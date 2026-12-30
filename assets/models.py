import secrets
from urllib.parse import urlparse

from django.conf import settings
from django.db import models

from accounts.models import BaseModel


def _default_verification_token() -> str:
    return f"ids-verify-{secrets.token_hex(16)}"


class Asset(BaseModel):
    ASSET_TYPE_CHOICES = [
        ("DOMAIN", "Domain"),
        ("URL", "Web URL"),
        ("IP", "IP Address"),
        ("GIT_REPO", "Git Repository"),
    ]
    CRITICALITY_CHOICES = [
        ("LOW", "Low"),
        ("MEDIUM", "Medium"),
        ("HIGH", "High"),
        ("CRITICAL", "Critical"),
    ]
    VERIFICATION_METHOD_CHOICES = [
        ("NONE", "Not Verified"),
        ("DNS_TXT", "DNS TXT Record"),
        ("HTTP_WELL_KNOWN", "HTTP Well-Known File"),
        ("ADMIN_APPROVED", "Admin Approved"),
    ]

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="assets",
    )
    name = models.CharField(max_length=200)
    asset_type = models.CharField(max_length=20, choices=ASSET_TYPE_CHOICES, default="URL")
    target = models.CharField(max_length=500, db_index=True)
    criticality = models.CharField(max_length=20, choices=CRITICALITY_CHOICES, default="MEDIUM")
    verification_token = models.CharField(
        max_length=64, default=_default_verification_token, editable=False
    )
    verification_method = models.CharField(
        max_length=24, choices=VERIFICATION_METHOD_CHOICES, default="NONE"
    )
    is_verified = models.BooleanField(default=False)
    verified_at = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_asset"
        ordering = ["-created_at"]

    @property
    def hostname(self) -> str:
        raw = self.target.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            return (parsed.hostname or "").lower()
        return raw.split("/")[0].split(":")[0].lower()

    @property
    def dns_txt_record_name(self) -> str:
        return f"_ids-verify.{self.hostname}" if self.hostname else ""

    @property
    def well_known_url(self) -> str:
        return f"https://{self.hostname}/.well-known/ids-verify.txt" if self.hostname else ""

    def __str__(self):
        return f"{self.name} ({self.target})"
