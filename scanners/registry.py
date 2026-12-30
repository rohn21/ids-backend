from __future__ import annotations

import shutil
import socket

from django.conf import settings

from .base import BaseScanner
from .engines.malware import FileMalwareScanner
from .engines.repo_scan import RepoSecurityScanner
from .engines.url_intel import URLIntelScanner
from .engines.web_exposure import WebExposureScanner

SCANNER_REGISTRY: dict[str, type[BaseScanner]] = {
    "URL_INTEL": URLIntelScanner,
    "FILE_MALWARE": FileMalwareScanner,
    "WEB_EXPOSURE": WebExposureScanner,
    "REPO_SECURITY": RepoSecurityScanner,
}


def get_scanner(scan_type: str) -> BaseScanner:
    cls = SCANNER_REGISTRY.get(scan_type.upper())
    if not cls:
        raise ValueError(f"Unsupported scan_type '{scan_type}'. Valid: {list(SCANNER_REGISTRY)}")
    return cls()


def detect_engine_capabilities() -> dict[str, dict[str, bool | str]]:
    clam_online = False
    try:
        with socket.create_connection(
            (getattr(settings, "CLAMAV_HOST", "127.0.0.1"), getattr(settings, "CLAMAV_PORT", 3310)),
            timeout=0.5,
        ):
            clam_online = True
    except OSError:
        clam_online = False

    return {
        "dnspython_threat_feeds": {"available": True, "mode": "built-in"},
        "static_yara_malware": {"available": True, "mode": "built-in"},
        "tls_x509_audit": {"available": True, "mode": "built-in"},
        "osv_dev_sca": {"available": bool(getattr(settings, "ENABLE_OSV_API", True)), "mode": "free-api"},
        "clamav": {"available": clam_online, "mode": "daemon" if clam_online else "fallback-builtin"},
        "nmap": {"available": bool(shutil.which("nmap")), "mode": "cli" if shutil.which("nmap") else "fallback-socket"},
        "nuclei": {"available": bool(shutil.which("nuclei")), "mode": "cli" if shutil.which("nuclei") else "fallback-builtin"},
        "gitleaks": {"available": bool(shutil.which("gitleaks")), "mode": "cli" if shutil.which("gitleaks") else "fallback-builtin"},
    }
