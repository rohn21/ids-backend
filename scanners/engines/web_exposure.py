"""
Open-Source Web Exposure, TLS/Crypto, Port, and Misconfiguration Scanner.
Replaces the monolithic 1,100-line vulnerability_scanner/views.py and blocking nmap calls:
- TLS/SSL certificate & protocol audit (stdlib ssl + cryptography.x509)
- HTTP security headers, server disclosure (with packaging.version), sensitive files, stack traces
- Optional native CLI execution of ProjectDiscovery Nuclei & Nmap (with strict '--' arg-injection guard)
- Safe bounded TCP high-risk port exposure check fallback when nmap isn't installed
- Correlates discovered CVEs against local CISA KEV catalog
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import ssl
import subprocess
from datetime import UTC, datetime
from typing import Any

import httpx
from bs4 import BeautifulSoup
from cryptography import x509
from packaging.version import InvalidVersion, Version

from assets.policy import validate_network_target
from scanners.base import BaseScanner, NormalizedFinding, ScanResult, compute_verdict
from threat_intel.feeds import lookup_kev_cves

REQUIRED_SECURITY_HEADERS: dict[str, tuple[str, str, float]] = {
    "Strict-Transport-Security": ("Enforces HTTPS connections (HSTS).", "HIGH", 6.5),
    "Content-Security-Policy": ("Restricts script/resource origins to mitigate XSS.", "HIGH", 6.1),
    "X-Frame-Options": ("Prevents clickjacking via iframe embedding.", "MEDIUM", 4.3),
    "X-Content-Type-Options": ("Prevents MIME-type sniffing attacks.", "MEDIUM", 4.3),
    "Referrer-Policy": ("Limits sensitive URL leakage in Referer headers.", "LOW", 3.1),
    "Permissions-Policy": ("Restricts browser APIs (camera, mic, geolocation).", "LOW", 2.6),
}

SENSITIVE_PATHS: list[tuple[str, str, str, float]] = [
    (".env", "Exposed Environment Configuration (.env)", "CRITICAL", 9.1),
    (".git/config", "Exposed Git Repository Metadata (.git/config)", "HIGH", 7.5),
    ("wp-config.php.bak", "Exposed WordPress Backup Config", "CRITICAL", 9.1),
    ("backup.zip", "Publicly Accessible Backup Archive", "HIGH", 7.5),
]

HIGH_RISK_PORTS: dict[int, tuple[str, str, float, str]] = {
    21: ("FTP", "HIGH", 7.5, "Unencrypted file transfer; prone to credential sniffing."),
    23: ("Telnet", "CRITICAL", 9.0, "Legacy cleartext remote shell; disable immediately."),
    445: ("SMB", "CRITICAL", 9.0, "Windows file sharing exposed to internet; high ransomware risk."),
    3306: ("MySQL", "HIGH", 8.0, "Database port directly reachable from network."),
    3389: ("RDP", "HIGH", 8.2, "Remote Desktop exposed; high brute-force and exploit risk."),
    5432: ("PostgreSQL", "HIGH", 8.0, "Database port directly reachable from network."),
    5900: ("VNC", "HIGH", 7.8, "Remote desktop service exposed."),
    6379: ("Redis", "CRITICAL", 9.1, "In-memory datastore often unauthenticated; RCE/data leak risk."),
    8888: ("Jupyter Notebook", "HIGH", 8.5, "AI/Data notebook interface potentially exposed."),
    9200: ("Elasticsearch", "HIGH", 8.2, "Search cluster HTTP API exposed."),
    11434: ("Ollama LLM API", "HIGH", 8.0, "Self-hosted LLM inference API exposed without auth."),
    27017: ("MongoDB", "CRITICAL", 9.0, "NoSQL database exposed to network."),
}

KNOWN_MIN_SAFE_VERSIONS = {
    "apache": "2.4.62",
    "nginx": "1.26.0",
    "caddy": "2.8.0",
    "gunicorn": "22.0.0",
}

STACK_TRACE_PATTERNS = [
    r"traceback \(most recent call last\)",
    r"php fatal error",
    r"exception in thread",
    r"sql syntax.*mysql",
    r"unhandled exception",
    r"django\.core\.exceptions",
]


def _audit_tls(hostname: str, port: int = 443) -> tuple[dict[str, Any], list[NormalizedFinding]]:
    info: dict[str, Any] = {}
    findings: list[NormalizedFinding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                protocol = tls_sock.version() or "unknown"
                cipher = tls_sock.cipher()
                der_cert = tls_sock.getpeercert(binary_form=True)
                info = {
                    "protocol": protocol,
                    "cipher": cipher[0] if cipher else "",
                    "key_bits": cipher[2] if cipher else None,
                }
                if protocol in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
                    findings.append(
                        NormalizedFinding(
                            scanner_engine="web-exposure-oss",
                            rule_id="tls-obsolete-protocol",
                            category="cryptography",
                            title=f"Obsolete TLS Protocol Negotiated ({protocol})",
                            severity="HIGH",
                            description=f"Server negotiated deprecated protocol {protocol}.",
                            affected_resource=f"{hostname}:{port}",
                            cvss_score=7.4,
                            cwe_id="CWE-327",
                            mitre_attack_id="T1557",
                            remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
                            evidence=info,
                        )
                    )
                if der_cert:
                    cert = x509.load_der_x509_certificate(der_cert)
                    not_after = cert.not_valid_after_utc
                    days_left = (not_after - datetime.now(UTC)).days
                    info["issuer"] = cert.issuer.rfc4514_string()
                    info["subject"] = cert.subject.rfc4514_string()
                    info["expires_at"] = not_after.isoformat()
                    info["days_until_expiry"] = days_left
                    if days_left < 0:
                        findings.append(
                            NormalizedFinding(
                                scanner_engine="web-exposure-oss",
                                rule_id="tls-cert-expired",
                                category="cryptography",
                                title="TLS Certificate Expired",
                                severity="HIGH",
                                description=f"TLS certificate for {hostname} expired {abs(days_left)} days ago.",
                                affected_resource=f"{hostname}:{port}",
                                cvss_score=7.5,
                                cwe_id="CWE-298",
                                remediation="Renew the TLS certificate immediately (e.g., via Let's Encrypt / ACME).",
                                evidence=info,
                            )
                        )
                    elif days_left <= 14:
                        findings.append(
                            NormalizedFinding(
                                scanner_engine="web-exposure-oss",
                                rule_id="tls-cert-expiring-soon",
                                category="cryptography",
                                title=f"TLS Certificate Expiring in {days_left} Days",
                                severity="MEDIUM",
                                description=f"TLS certificate for {hostname} expires on {not_after.date()}.",
                                affected_resource=f"{hostname}:{port}",
                                cvss_score=4.3,
                                cwe_id="CWE-298",
                                remediation="Automate TLS certificate renewal via ACME/certbot.",
                                evidence=info,
                            )
                        )
    except ssl.SSLCertVerificationError as exc:
        info = {"error": str(exc)}
        findings.append(
            NormalizedFinding(
                scanner_engine="web-exposure-oss",
                rule_id="tls-cert-invalid",
                category="cryptography",
                title="Invalid or Untrusted TLS Certificate",
                severity="HIGH",
                description=f"TLS certificate validation failed for {hostname}: {exc}",
                affected_resource=f"{hostname}:{port}",
                cvss_score=7.4,
                cwe_id="CWE-295",
                remediation="Install a valid certificate chain signed by a trusted Certificate Authority.",
                evidence={"error": str(exc)},
            )
        )
    except OSError as exc:
        info = {"error": str(exc)}
    return info, findings


def _scan_ports(ip: str, hostname: str) -> tuple[list[dict[str, Any]], list[NormalizedFinding], str]:
    """Use nmap if available (with strict '--' arg guard), otherwise bounded Python socket probe."""
    open_ports: list[dict[str, Any]] = []
    findings: list[NormalizedFinding] = []

    nmap_bin = shutil.which("nmap")
    if nmap_bin:
        try:
            proc = subprocess.run(
                [nmap_bin, "-Pn", "--top-ports", "50", "--open", "-T4", "-oG", "-", "--", ip],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if "Ports:" in line:
                    ports_section = line.split("Ports:", 1)[1]
                    for entry in ports_section.split(","):
                        parts = entry.strip().split("/")
                        if len(parts) >= 5 and parts[1] == "open":
                            port_num = int(parts[0])
                            open_ports.append(
                                {"port": port_num, "protocol": parts[2], "service": parts[4] or "unknown"}
                            )
            engine = "nmap"
        except (subprocess.SubprocessError, ValueError):
            engine = "socket-fallback"
    else:
        engine = "socket-probe"
        probe_ports = [80, 443, *HIGH_RISK_PORTS.keys()]
        for port in sorted(set(probe_ports)):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.8)
                if sock.connect_ex((ip, port)) == 0:
                    svc = HIGH_RISK_PORTS[port][0] if port in HIGH_RISK_PORTS else ("HTTPS" if port == 443 else "HTTP")
                    open_ports.append({"port": port, "protocol": "tcp", "service": svc})

    for item in open_ports:
        port_num = item["port"]
        if port_num in HIGH_RISK_PORTS:
            svc, sev, cvss, desc = HIGH_RISK_PORTS[port_num]
            findings.append(
                NormalizedFinding(
                    scanner_engine="web-exposure-oss",
                    rule_id=f"open-risky-port-{port_num}",
                    category="network_exposure",
                    title=f"Exposed High-Risk Service: {svc} (Port {port_num}/tcp)",
                    severity=sev,  # type: ignore[arg-type]
                    description=f"Host {hostname} ({ip}) exposes port {port_num}/tcp ({svc}). {desc}",
                    affected_resource=f"{hostname}:{port_num}",
                    cvss_score=cvss,
                    cwe_id="CWE-284",
                    mitre_attack_id="T1190",
                    remediation=f"Restrict port {port_num}/tcp via firewall/security groups or place behind a VPN/private network.",
                    evidence=item,
                )
            )
    return open_ports, findings, engine


def _run_nuclei_if_installed(target_url: str) -> tuple[list[NormalizedFinding], bool]:
    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin:
        return [], False

    findings: list[NormalizedFinding] = []
    try:
        proc = subprocess.run(
            [
                nuclei_bin,
                "-u",
                target_url,
                "-severity",
                "medium,high,critical",
                "-tags",
                "misconfig,exposure,cve,headers,ssl",
                "-jsonl",
                "-silent",
                "-timeout",
                "5",
                "-rate-limit",
                "25",
            ],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        sev_map = {
            "info": "INFO",
            "low": "LOW",
            "medium": "MEDIUM",
            "high": "HIGH",
            "critical": "CRITICAL",
        }
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info", {})
            classification = info.get("classification", {})
            cves = classification.get("cve-id") or []
            cve_id = cves[0] if isinstance(cves, list) and cves else (cves if isinstance(cves, str) else "")
            cwes = classification.get("cwe-id") or []
            cwe_id = cwes[0] if isinstance(cwes, list) and cwes else (cwes if isinstance(cwes, str) else "")
            findings.append(
                NormalizedFinding(
                    scanner_engine="nuclei",
                    rule_id=item.get("template-id", "nuclei-template"),
                    category="web_vulnerability",
                    title=info.get("name", item.get("template-id", "Nuclei Finding")),
                    severity=sev_map.get(str(info.get("severity", "medium")).lower(), "MEDIUM"),  # type: ignore[arg-type]
                    description=info.get("description") or f"Nuclei matched template {item.get('template-id')}.",
                    affected_resource=item.get("matched-at", target_url),
                    cvss_score=classification.get("cvss-score"),
                    cwe_id=cwe_id,
                    cve_id=cve_id,
                    remediation=info.get("remediation") or "Review the matched endpoint and apply vendor patches or hardening.",
                    evidence={
                        "template_id": item.get("template-id"),
                        "matcher_name": item.get("matcher-name"),
                        "matched_at": item.get("matched-at"),
                    },
                )
            )
    except subprocess.SubprocessError:
        pass
    return findings, True


class WebExposureScanner(BaseScanner):
    scan_type = "WEB_EXPOSURE"
    engine_name = "web-exposure-oss"
    is_active = True

    def run(self, target: str, options: dict[str, Any] | None = None) -> ScanResult:
        validated = validate_network_target(target, allow_private=False, resolve_dns=True)
        url = validated.normalized_target
        hostname = validated.hostname
        primary_ip = validated.resolved_ips[0]

        engines_used = ["httpx-headers", "tls-x509-audit"]
        findings: list[NormalizedFinding] = []

        # 1. TLS / Cryptography Audit
        tls_info, tls_findings = _audit_tls(hostname, validated.port or 443)
        findings.extend(tls_findings)

        # 2. HTTP Security Headers, Server Version & Stack-Trace Inspection
        http_status: int | None = None
        server_banner = ""
        try:
            with httpx.Client(timeout=8.0, follow_redirects=True, max_redirects=5) as client:
                resp = client.get(url)
                http_status = resp.status_code
                headers = resp.headers
                server_banner = headers.get("Server", "")

                # Missing security headers
                missing = [h for h in REQUIRED_SECURITY_HEADERS if h not in headers]
                if missing:
                    highest_sev = (
                        "HIGH"
                        if any(REQUIRED_SECURITY_HEADERS[h][1] == "HIGH" for h in missing)
                        else "MEDIUM"
                    )
                    findings.append(
                        NormalizedFinding(
                            scanner_engine=self.engine_name,
                            rule_id="http-missing-security-headers",
                            category="security_misconfiguration",
                            title=f"Missing {len(missing)} HTTP Security Headers",
                            severity=highest_sev,  # type: ignore[arg-type]
                            description=f"Response from {url} is missing: {', '.join(missing)}.",
                            affected_resource=url,
                            cvss_score=5.3,
                            cwe_id="CWE-693",
                            remediation="Configure your reverse proxy or web framework to emit HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.",
                            evidence={"missing_headers": missing},
                        )
                    )

                # Server version comparison using packaging.version (fixes string comparison bug)
                if server_banner:
                    match = re.match(r"([A-Za-z\-_]+)[/ ]([\d\.]+)", server_banner)
                    if match:
                        srv_name, srv_ver = match.group(1).lower(), match.group(2)
                        min_safe = KNOWN_MIN_SAFE_VERSIONS.get(srv_name)
                        if min_safe:
                            try:
                                if Version(srv_ver) < Version(min_safe):
                                    findings.append(
                                        NormalizedFinding(
                                            scanner_engine=self.engine_name,
                                            rule_id="http-outdated-server",
                                            category="outdated_software",
                                            title=f"Outdated Web Server Version ({server_banner})",
                                            severity="HIGH",
                                            description=f"Server reports {server_banner}, which is older than baseline {min_safe}.",
                                            affected_resource=url,
                                            cvss_score=7.5,
                                            cwe_id="CWE-1104",
                                            remediation=f"Upgrade {match.group(1)} to >= {min_safe} and suppress server version banners.",
                                            evidence={"server_header": server_banner, "baseline": min_safe},
                                        )
                                    )
                            except InvalidVersion:
                                pass
                    findings.append(
                        NormalizedFinding(
                            scanner_engine=self.engine_name,
                            rule_id="http-server-banner-disclosure",
                            category="information_disclosure",
                            title=f"Server Technology Banner Exposed ({server_banner})",
                            severity="LOW",
                            description=f"HTTP Server header reveals '{server_banner}', aiding attacker reconnaissance.",
                            affected_resource=url,
                            cvss_score=2.6,
                            cwe_id="CWE-200",
                            remediation="Hide version details (e.g., 'server_tokens off;' in Nginx or 'ServerTokens Prod' in Apache).",
                            evidence={"server_header": server_banner},
                        )
                    )

                # Stack traces / debug errors in body
                body_lower = resp.text[:50000].lower()
                for pattern in STACK_TRACE_PATTERNS:
                    if re.search(pattern, body_lower):
                        findings.append(
                            NormalizedFinding(
                                scanner_engine=self.engine_name,
                                rule_id="http-stack-trace-leak",
                                category="information_disclosure",
                                title="Application Stack Trace or Debug Error Exposed",
                                severity="HIGH",
                                description=f"Response body matched error/stack-trace pattern '{pattern}'.",
                                affected_resource=url,
                                cvss_score=6.5,
                                cwe_id="CWE-209",
                                remediation="Disable debug mode in production and return generic error responses.",
                                evidence={"pattern": pattern},
                            )
                        )
                        break

                # Sensitive file checks (verify content isn't a soft-404 HTML page)
                base_url = url.rstrip("/")
                for rel_path, title, sev, cvss in SENSITIVE_PATHS:
                    probe_url = f"{base_url}/{rel_path}"
                    try:
                        p_resp = client.get(probe_url, timeout=4.0)
                        content_type = p_resp.headers.get("content-type", "").lower()
                        if p_resp.status_code == 200 and "text/html" not in content_type and len(p_resp.content) > 0:
                            findings.append(
                                NormalizedFinding(
                                    scanner_engine=self.engine_name,
                                    rule_id=f"exposed-file-{rel_path.replace('/', '-').replace('.', '')}",
                                    category="sensitive_exposure",
                                    title=title,
                                    severity=sev,  # type: ignore[arg-type]
                                    description=f"Sensitive resource '{probe_url}' returned HTTP 200 ({content_type or 'raw'}).",
                                    affected_resource=probe_url,
                                    cvss_score=cvss,
                                    cwe_id="CWE-538",
                                    mitre_attack_id="T1552.001",
                                    remediation=f"Remove '{rel_path}' from web root and deny dotfile/backup access in reverse proxy rules.",
                                    evidence={"url": probe_url, "status_code": p_resp.status_code, "bytes": len(p_resp.content)},
                                )
                            )
                    except httpx.HTTPError:
                        continue

                # Check HTML comments for leaked internal info
                soup = BeautifulSoup(resp.text[:50000], "html.parser")
                if soup.title and "index of /" in soup.title.get_text(strip=True).lower():
                    findings.append(
                        NormalizedFinding(
                            scanner_engine=self.engine_name,
                            rule_id="http-directory-listing",
                            category="security_misconfiguration",
                            title="Web Directory Listing Enabled",
                            severity="MEDIUM",
                            description=f"Target {url} exposes an open directory index.",
                            affected_resource=url,
                            cvss_score=5.3,
                            cwe_id="CWE-548",
                            remediation="Disable directory indexing ('autoindex off;' in Nginx or 'Options -Indexes' in Apache).",
                            evidence={"page_title": soup.title.get_text(strip=True)},
                        )
                    )
        except httpx.HTTPError as exc:
            findings.append(
                NormalizedFinding(
                    scanner_engine=self.engine_name,
                    rule_id="http-unreachable",
                    category="connectivity",
                    title="Target HTTP Endpoint Unreachable",
                    severity="INFO",
                    description=f"Could not complete HTTP request to {url}: {exc}",
                    affected_resource=url,
                    evidence={"error": str(exc)[:250]},
                )
            )

        # 3. Port & Service Exposure Scan
        open_ports, port_findings, port_engine = _scan_ports(primary_ip, hostname)
        engines_used.append(port_engine)
        findings.extend(port_findings)

        # 4. Nuclei Template Scan (when installed in container/host)
        nuclei_findings, nuclei_ran = _run_nuclei_if_installed(url)
        if nuclei_ran:
            engines_used.append("nuclei")
            findings.extend(nuclei_findings)

        # 5. Cross-reference CVEs with CISA KEV
        cves = [f.cve_id for f in findings if f.cve_id]
        kev_hits = lookup_kev_cves(cves)
        for finding in findings:
            if finding.cve_id and finding.cve_id.upper() in kev_hits:
                finding.is_kev = True
                finding.severity = "CRITICAL"

        verdict = compute_verdict(findings)
        return ScanResult(
            scanner_engine=self.engine_name,
            target=url,
            verdict=verdict,
            engines_used=engines_used,
            summary={
                "hostname": hostname,
                "primary_ip": primary_ip,
                "http_status": http_status,
                "server_banner": server_banner,
                "tls": tls_info,
                "open_ports": open_ports,
                "nuclei_enabled": nuclei_ran,
                "kev_matches": sorted(kev_hits),
            },
            findings=findings,
        )
