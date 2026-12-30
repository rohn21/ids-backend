"""
Open-Source URL & Domain Threat Intelligence Scanner.
Replaces VirusTotal API with:
- Local synced open-source feeds (URLhaus, ThreatFox, OpenPhish, Builtin)
- dnspython full record inspection + SPF/DMARC email auth hygiene
- Reverse DNS PTR lookups
- Free RDAP domain registration lookup
- Safe HTTP reachability/redirect inspection
"""

from __future__ import annotations

import socket
from typing import Any

import dns.exception
import dns.resolver
import httpx

from assets.policy import validate_network_target
from scanners.base import BaseScanner, NormalizedFinding, ScanResult, compute_verdict
from threat_intel.feeds import lookup_url_indicators


def _query_dns(domain: str, record_type: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=4.0)
        return [rdata.to_text().strip('"') for rdata in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
        return []


def _reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def _lookup_rdap(domain: str) -> dict[str, Any]:
    try:
        resp = httpx.get(
            f"https://rdap.org/domain/{domain}",
            timeout=5.0,
            follow_redirects=True,
            headers={"Accept": "application/rdap+json"},
        )
        if resp.status_code == 200:
            data = resp.json()
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
            return {
                "handle": data.get("handle"),
                "status": data.get("status", []),
                "events": events,
            }
    except Exception:
        pass
    return {}


class URLIntelScanner(BaseScanner):
    scan_type = "URL_INTEL"
    engine_name = "url-intel-oss"
    is_active = False

    def run(self, target: str, options: dict[str, Any] | None = None) -> ScanResult:
        validated = validate_network_target(target, allow_private=False, resolve_dns=True)
        domain = validated.hostname
        url = validated.normalized_target
        engines_used = ["dnspython", "local-threat-feeds"]
        findings: list[NormalizedFinding] = []

        # 1. DNS Enumeration
        dns_records = {
            "A": _query_dns(domain, "A"),
            "AAAA": _query_dns(domain, "AAAA"),
            "MX": _query_dns(domain, "MX"),
            "TXT": _query_dns(domain, "TXT"),
            "CNAME": _query_dns(domain, "CNAME"),
            "NS": _query_dns(domain, "NS"),
        }
        dmarc_records = _query_dns(f"_dmarc.{domain}", "TXT")
        ips = list(dict.fromkeys(validated.resolved_ips + dns_records["A"]))
        reverse_lookups = {ip: _reverse_dns(ip) for ip in ips[:6]}

        # 2. Local Open-Source Threat Feed Matching (URLhaus, ThreatFox, OpenPhish)
        ioc_matches = lookup_url_indicators(url, domain, ips)
        for match in ioc_matches:
            findings.append(
                NormalizedFinding(
                    scanner_engine=self.engine_name,
                    rule_id=f"threat-feed-{match['source'].lower()}",
                    category="threat_intel",
                    title=f"Threat Feed Match ({match['source']}): {match['threat_type'] or match['indicator_type']}",
                    severity=match["severity"],
                    description=(
                        f"Indicator '{match['value']}' ({match['indicator_type']}) matched active "
                        f"open-source threat feed {match['source']} with confidence {match['confidence']}%."
                    ),
                    affected_resource=match["value"],
                    cvss_score=8.8 if match["severity"] in {"HIGH", "CRITICAL"} else 5.3,
                    cwe_id="CWE-506",
                    mitre_attack_id="T1583",
                    remediation="Block this URL/domain/IP at egress proxies and DNS firewalls; investigate any host that communicated with it.",
                    evidence=match,
                )
            )

        # 3. Email Security Hygiene (SPF & DMARC)
        has_spf = any("v=spf1" in rec.lower() for rec in dns_records["TXT"])
        has_dmarc = any("v=dmarc1" in rec.lower() for rec in dmarc_records)
        if not has_spf:
            findings.append(
                NormalizedFinding(
                    scanner_engine=self.engine_name,
                    rule_id="dns-missing-spf",
                    category="dns_hygiene",
                    title="Missing SPF DNS Record",
                    severity="LOW",
                    description=f"Domain '{domain}' does not publish an SPF TXT record, weakening anti-spoofing defenses.",
                    affected_resource=domain,
                    cvss_score=3.7,
                    cwe_id="CWE-290",
                    mitre_attack_id="T1566",
                    remediation="Publish a valid SPF TXT record (e.g., 'v=spf1 include:_spf.yourprovider.com -all').",
                    evidence={"txt_records": dns_records["TXT"][:10]},
                )
            )
        if not has_dmarc:
            findings.append(
                NormalizedFinding(
                    scanner_engine=self.engine_name,
                    rule_id="dns-missing-dmarc",
                    category="dns_hygiene",
                    title="Missing DMARC Policy",
                    severity="MEDIUM",
                    description=f"Domain '{domain}' does not publish a _dmarc.{domain} TXT policy, increasing phishing/spoofing risk.",
                    affected_resource=f"_dmarc.{domain}",
                    cvss_score=4.3,
                    cwe_id="CWE-290",
                    mitre_attack_id="T1566",
                    remediation="Add a DMARC TXT record at _dmarc.<domain> starting with 'v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>'.",
                    evidence={"dmarc_records": dmarc_records},
                )
            )

        # 4. Insecure Cleartext Scheme Check
        if validated.scheme == "http":
            findings.append(
                NormalizedFinding(
                    scanner_engine=self.engine_name,
                    rule_id="url-cleartext-http",
                    category="transport_security",
                    title="Target Uses Unencrypted HTTP",
                    severity="MEDIUM",
                    description=f"Target '{url}' was submitted over cleartext HTTP instead of HTTPS.",
                    affected_resource=url,
                    cvss_score=5.3,
                    cwe_id="CWE-319",
                    mitre_attack_id="T1557",
                    remediation="Enforce HTTPS with TLS 1.2+ and HTTP Strict Transport Security (HSTS).",
                    evidence={"scheme": validated.scheme},
                )
            )

        # 5. Passive HTTP Head/Reachability + RDAP
        http_probe: dict[str, Any] = {}
        try:
            resp = httpx.get(url, timeout=6.0, follow_redirects=False)
            http_probe = {
                "status_code": resp.status_code,
                "server": resp.headers.get("server", ""),
                "location": resp.headers.get("location", ""),
                "content_type": resp.headers.get("content-type", ""),
            }
            engines_used.append("httpx-probe")
        except httpx.HTTPError as exc:
            http_probe = {"error": str(exc)[:200]}

        rdap_info = _lookup_rdap(domain)
        if rdap_info:
            engines_used.append("rdap")

        verdict = compute_verdict(findings, is_malware_scan=bool(ioc_matches))

        return ScanResult(
            scanner_engine=self.engine_name,
            target=url,
            verdict=verdict,
            engines_used=engines_used,
            summary={
                "hostname": domain,
                "resolved_ips": ips,
                "dns_records": dns_records,
                "dmarc_records": dmarc_records,
                "reverse_lookups": reverse_lookups,
                "threat_feed_matches": len(ioc_matches),
                "http_probe": http_probe,
                "rdap": rdap_info,
            },
            findings=findings,
        )
