"""
Target validation, SSRF protection, CLI argument-injection defense,
and Domain Ownership Verification policy engine.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx
from django.conf import settings

FORBIDDEN_CHAR_RE = re.compile(r"[\s;&|`$<>\\'\"]")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


class TargetPolicyError(ValueError):
    """Raised when a target violates SSRF, format, or authorization policies."""


@dataclass(frozen=True)
class ValidatedTarget:
    raw_target: str
    normalized_target: str
    hostname: str
    resolved_ips: list[str]
    scheme: str
    port: int | None


def is_ip_forbidden(ip_str: str) -> bool:
    """Return True if an IP belongs to private, loopback, link-local, or reserved space."""
    ip_obj = ipaddress.ip_address(ip_str)
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolve_host_ips(hostname: str) -> list[str]:
    try:
        ipaddress.ip_address(hostname)
        return [hostname]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetPolicyError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise TargetPolicyError(f"No IP addresses resolved for '{hostname}'.")
    return ips


def validate_network_target(
    target: str,
    *,
    allow_private: bool = False,
    resolve_dns: bool = True,
) -> ValidatedTarget:
    """
    Validate a URL, domain, or IP target against SSRF and CLI argument-injection attacks.
    """
    if not target or not isinstance(target, str):
        raise TargetPolicyError("Target is required.")

    raw = target.strip()
    if not raw or len(raw) > 500:
        raise TargetPolicyError("Target must be between 1 and 500 characters.")

    if raw.startswith("-"):
        raise TargetPolicyError("Target cannot start with '-' (argument injection blocked).")

    if FORBIDDEN_CHAR_RE.search(raw):
        raise TargetPolicyError("Target contains forbidden whitespace or shell metacharacters.")

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https"}:
            raise TargetPolicyError("Only http:// and https:// schemes are permitted.")
        if parsed.username or parsed.password:
            raise TargetPolicyError("Embedded credentials in URLs are not permitted.")
        hostname = (parsed.hostname or "").lower().rstrip(".")
        scheme = parsed.scheme
        port = parsed.port
        normalized = raw
    else:
        parsed = urlparse(f"https://{raw}")
        hostname = (parsed.hostname or "").lower().rstrip(".")
        scheme = "https"
        port = parsed.port
        normalized = f"https://{raw}"

    if not hostname or hostname.startswith("-"):
        raise TargetPolicyError("Invalid or empty hostname.")

    # Validate IP literal or RFC hostname
    is_literal_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_literal_ip = True
    except ValueError:
        if not HOSTNAME_RE.match(hostname):
            raise TargetPolicyError(f"Invalid hostname format: '{hostname}'.") from None

    if is_literal_ip and not allow_private and is_ip_forbidden(hostname):
        raise TargetPolicyError(
            f"Scanning private, loopback, or reserved IP addresses ({hostname}) is blocked (SSRF policy)."
        )

    resolved_ips: list[str] = []
    if resolve_dns:
        resolved_ips = resolve_host_ips(hostname)
        if not allow_private:
            for ip in resolved_ips:
                if is_ip_forbidden(ip):
                    raise TargetPolicyError(
                        f"Target '{hostname}' resolves to restricted IP {ip} (SSRF policy blocked)."
                    )

    return ValidatedTarget(
        raw_target=raw,
        normalized_target=normalized,
        hostname=hostname,
        resolved_ips=resolved_ips,
        scheme=scheme,
        port=port,
    )


def validate_git_repo_url(repo_url: str) -> str:
    if not repo_url or not isinstance(repo_url, str):
        raise TargetPolicyError("Repository URL is required.")
    raw = repo_url.strip()
    if raw.startswith("-") or FORBIDDEN_CHAR_RE.search(raw):
        raise TargetPolicyError("Repository URL contains forbidden characters.")
    parsed = urlparse(raw)
    if parsed.scheme != "https" or not parsed.hostname:
        raise TargetPolicyError("Only public https:// Git repository URLs are permitted.")
    if parsed.username or parsed.password:
        raise TargetPolicyError("Embedded credentials in repository URLs are not permitted.")
    validate_network_target(raw, allow_private=False, resolve_dns=False)
    return raw


def check_active_scan_authorization(user, hostname: str, asset=None) -> None:
    """
    Enforce domain ownership verification before running intrusive/active scans.
    """
    from .models import Asset

    if getattr(settings, "ALLOW_UNVERIFIED_ACTIVE_SCANS", False):
        return

    allowlist = {h.lower() for h in getattr(settings, "ACTIVE_SCAN_ALLOWLIST", set())}
    if hostname.lower() in allowlist:
        return

    if getattr(user, "is_staff", False) or getattr(user, "is_superuser", False) or getattr(
        user, "role", None
    ) == "admin":
        return

    if asset is not None and asset.is_verified and asset.hostname == hostname.lower():
        return

    verified_assets = Asset.objects.filter(owner=user, is_verified=True)
    for item in verified_assets:
        if item.hostname == hostname.lower() or hostname.lower().endswith(f".{item.hostname}"):
            return

    raise TargetPolicyError(
        f"Active scanning of '{hostname}' requires verified domain ownership. "
        f"Register '{hostname}' under Assets and verify via DNS TXT (_ids-verify.{hostname}) "
        f"or https://{hostname}/.well-known/ids-verify.txt (or add to ACTIVE_SCAN_ALLOWLIST)."
    )


def verify_asset_ownership(asset, method: str) -> tuple[bool, str]:
    """
    Verify ownership of an Asset via DNS TXT or HTTP /.well-known/ids-verify.txt.
    """
    hostname = asset.hostname
    if not hostname:
        return False, "Asset does not have a valid hostname."

    token = asset.verification_token

    if method == "DNS_TXT":
        for record_name in (f"_ids-verify.{hostname}", hostname):
            try:
                answers = dns.resolver.resolve(record_name, "TXT", lifetime=5.0)
                for rdata in answers:
                    txt_value = "".join(
                        part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                        for part in getattr(rdata, "strings", [rdata.to_text()])
                    )
                    if token in txt_value:
                        return True, f"Verified via DNS TXT record on {record_name}."
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
                continue
        return False, (
            f"Verification token not found in DNS TXT records for _ids-verify.{hostname} or {hostname}."
        )

    if method == "HTTP_WELL_KNOWN":
        url = f"https://{hostname}/.well-known/ids-verify.txt"
        try:
            validate_network_target(url, allow_private=False, resolve_dns=True)
            resp = httpx.get(url, timeout=8.0, follow_redirects=False)
            if resp.status_code == 200 and token in resp.text:
                return True, f"Verified via HTTP file at {url}."
            return False, f"Token not found at {url} (HTTP {resp.status_code})."
        except (TargetPolicyError, httpx.HTTPError) as exc:
            return False, f"HTTP verification failed: {exc}"

    return False, f"Unsupported verification method: {method}."
