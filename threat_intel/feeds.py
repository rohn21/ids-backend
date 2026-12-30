"""
Open-source, zero-API-key threat intelligence feed syncers and local lookup service.
Replaces rate-limited 3rd-party APIs (VirusTotal) with locally synced feeds:
- abuse.ch URLhaus (malware distribution URLs)
- OpenPhish Community (active phishing URLs)
- abuse.ch ThreatFox (C2 IPs, domains, hashes)
- CISA KEV (Known Exploited Vulnerabilities)
"""

from __future__ import annotations

import csv
import io
import logging
from urllib.parse import urlparse

import httpx
from django.utils import timezone

from .models import FeedSyncRun, ThreatIndicator

logger = logging.getLogger(__name__)

URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_online/"
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
THREATFOX_CSV_URL = "https://threatfox.abuse.ch/export/csv/recent/"
CISA_KEV_JSON_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

# Standard EICAR test string SHA-256 + RFC-safe test IOCs for offline verification
BASELINE_INDICATORS = [
    {
        "indicator_type": "SHA256",
        "value": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "source": "BUILTIN",
        "threat_type": "eicar_antivirus_test_file",
        "severity": "HIGH",
        "confidence": 100,
        "metadata": {"description": "Standard EICAR antivirus test file signature"},
    },
    {
        "indicator_type": "DOMAIN",
        "value": "malware.wicar.org",
        "source": "BUILTIN",
        "threat_type": "security_test_domain",
        "severity": "MEDIUM",
        "confidence": 90,
        "metadata": {"description": "WICAR security test domain"},
    },
]


def _bulk_upsert(items: list[dict]) -> int:
    if not items:
        return 0
    objs = [
        ThreatIndicator(
            indicator_type=item["indicator_type"],
            value=item["value"][:1024],
            source=item["source"],
            threat_type=item.get("threat_type", "")[:120],
            severity=item.get("severity", "HIGH"),
            confidence=item.get("confidence", 80),
            metadata=item.get("metadata", {}),
            is_active=True,
        )
        for item in items
    ]
    ThreatIndicator.objects.bulk_create(objs, ignore_conflicts=True, batch_size=500)
    return len(objs)


def seed_baseline_indicators() -> int:
    return _bulk_upsert(BASELINE_INDICATORS)


def _run_feed_sync(source: str, loader_fn) -> FeedSyncRun:
    run = FeedSyncRun.objects.create(source=source, status="RUNNING")
    try:
        items = loader_fn()
        count = _bulk_upsert(items)
        run.status = "COMPLETED"
        run.records_ingested = count
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "records_ingested", "completed_at"])
    except Exception as exc:
        logger.warning("Threat feed sync failed for %s: %s", source, exc)
        run.status = "FAILED"
        run.error_message = str(exc)[:1000]
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "error_message", "completed_at"])
    return run


def sync_urlhaus(limit: int = 1500) -> FeedSyncRun:
    def _load() -> list[dict]:
        resp = httpx.get(URLHAUS_CSV_URL, timeout=20.0, follow_redirects=True)
        resp.raise_for_status()
        lines = [line for line in resp.text.splitlines() if line and not line.startswith("#")]
        reader = csv.reader(io.StringIO("\n".join(lines)))
        items: list[dict] = []
        seen: set[str] = set()
        for row in reader:
            if len(row) < 6:
                continue
            url = row[2].strip()
            threat = row[4].strip() or "malware_download"
            tags = row[5].strip()
            if url and url not in seen:
                seen.add(url)
                items.append(
                    {
                        "indicator_type": "URL",
                        "value": url,
                        "source": "URLHAUS",
                        "threat_type": threat,
                        "severity": "HIGH",
                        "confidence": 90,
                        "metadata": {"tags": tags},
                    }
                )
                host = (urlparse(url).hostname or "").lower()
                if host and host not in seen:
                    seen.add(host)
                    items.append(
                        {
                            "indicator_type": "DOMAIN",
                            "value": host,
                            "source": "URLHAUS",
                            "threat_type": threat,
                            "severity": "HIGH",
                            "confidence": 85,
                            "metadata": {"tags": tags},
                        }
                    )
            if len(items) >= limit:
                break
        return items

    return _run_feed_sync("URLHAUS", _load)


def sync_openphish(limit: int = 1500) -> FeedSyncRun:
    def _load() -> list[dict]:
        resp = httpx.get(OPENPHISH_FEED_URL, timeout=20.0, follow_redirects=True)
        resp.raise_for_status()
        items: list[dict] = []
        for line in resp.text.splitlines():
            url = line.strip()
            if not url or not url.startswith("http"):
                continue
            items.append(
                {
                    "indicator_type": "URL",
                    "value": url,
                    "source": "OPENPHISH",
                    "threat_type": "phishing",
                    "severity": "HIGH",
                    "confidence": 85,
                    "metadata": {},
                }
            )
            if len(items) >= limit:
                break
        return items

    return _run_feed_sync("OPENPHISH", _load)


def sync_threatfox(limit: int = 1500) -> FeedSyncRun:
    def _load() -> list[dict]:
        resp = httpx.get(THREATFOX_CSV_URL, timeout=20.0, follow_redirects=True)
        resp.raise_for_status()
        lines = [line for line in resp.text.splitlines() if line and not line.startswith("#")]
        reader = csv.reader(io.StringIO("\n".join(lines)))
        items: list[dict] = []
        type_map = {
            "url": "URL",
            "domain": "DOMAIN",
            "ip:port": "IP",
            "sha256_hash": "SHA256",
        }
        for row in reader:
            if len(row) < 8:
                continue
            ioc_value = row[2].strip().strip('"')
            ioc_type_raw = row[3].strip().strip('"')
            threat_type = row[4].strip().strip('"') or "c2"
            malware = row[5].strip().strip('"')
            mapped = type_map.get(ioc_type_raw)
            if not mapped or not ioc_value:
                continue
            if ioc_type_raw == "ip:port":
                ioc_value = ioc_value.split(":")[0]
            items.append(
                {
                    "indicator_type": mapped,
                    "value": ioc_value.lower() if mapped in {"DOMAIN", "SHA256"} else ioc_value,
                    "source": "THREATFOX",
                    "threat_type": f"{threat_type}:{malware}" if malware else threat_type,
                    "severity": "CRITICAL",
                    "confidence": 90,
                    "metadata": {"malware": malware},
                }
            )
            if len(items) >= limit:
                break
        return items

    return _run_feed_sync("THREATFOX", _load)


def sync_cisa_kev(limit: int = 2000) -> FeedSyncRun:
    def _load() -> list[dict]:
        resp = httpx.get(CISA_KEV_JSON_URL, timeout=20.0, follow_redirects=True)
        resp.raise_for_status()
        payload = resp.json()
        vulns = payload.get("vulnerabilities", [])[:limit]
        items: list[dict] = []
        for entry in vulns:
            cve = entry.get("cveID", "").strip().upper()
            if not cve:
                continue
            items.append(
                {
                    "indicator_type": "CVE",
                    "value": cve,
                    "source": "CISA_KEV",
                    "threat_type": entry.get("vulnerabilityName", "known_exploited")[:120],
                    "severity": "CRITICAL",
                    "confidence": 100,
                    "metadata": {
                        "vendor": entry.get("vendorProject", ""),
                        "product": entry.get("product", ""),
                        "required_action": entry.get("requiredAction", ""),
                        "due_date": entry.get("dueDate", ""),
                    },
                }
            )
        return items

    return _run_feed_sync("CISA_KEV", _load)


def sync_all_open_source_feeds() -> list[FeedSyncRun]:
    seed_baseline_indicators()
    return [
        sync_urlhaus(),
        sync_openphish(),
        sync_threatfox(),
        sync_cisa_kev(),
    ]


def lookup_url_indicators(url: str, domain: str, ips: list[str]) -> list[dict]:
    matches: list[dict] = []
    qs = ThreatIndicator.objects.filter(is_active=True)

    candidates = (
        list(qs.filter(indicator_type="URL", value__iexact=url))
        + list(qs.filter(indicator_type="DOMAIN", value__iexact=domain.lower()))
        + (list(qs.filter(indicator_type="IP", value__in=ips)) if ips else [])
    )
    seen_ids: set[int] = set()
    for ind in candidates:
        if ind.id in seen_ids:
            continue
        seen_ids.add(ind.id)
        matches.append(
            {
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "source": ind.source,
                "threat_type": ind.threat_type,
                "severity": ind.severity,
                "confidence": ind.confidence,
                "metadata": ind.metadata,
            }
        )
    return matches


def lookup_hash_indicators(sha256: str) -> list[dict]:
    matches = ThreatIndicator.objects.filter(
        is_active=True, indicator_type="SHA256", value__iexact=sha256.lower()
    )
    return [
        {
            "indicator_type": ind.indicator_type,
            "value": ind.value,
            "source": ind.source,
            "threat_type": ind.threat_type,
            "severity": ind.severity,
            "confidence": ind.confidence,
            "metadata": ind.metadata,
        }
        for ind in matches
    ]


def lookup_kev_cves(cves: list[str]) -> set[str]:
    if not cves:
        return set()
    normalized = [c.upper() for c in cves]
    return set(
        ThreatIndicator.objects.filter(
            is_active=True, indicator_type="CVE", source="CISA_KEV", value__in=normalized
        ).values_list("value", flat=True)
    )
