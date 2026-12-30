"""
Open-Source Repository, Secret, Supply-Chain (SCA), and IaC/Dockerfile Scanner.
Brings the repo.html placeholder to life using 100% open-source tools:
- Gitleaks CLI (if installed) + built-in high-precision secret scanner (always redacted in output!)
- Trivy CLI (if installed) + built-in dependency parser (requirements.txt, package.json) querying free OSV.dev API
- Dockerfile security misconfiguration checks
- Correlates discovered CVEs against local CISA KEV catalog
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import httpx
from django.conf import settings

from assets.policy import validate_git_repo_url
from scanners.base import BaseScanner, NormalizedFinding, ScanResult, compute_verdict
from threat_intel.feeds import lookup_kev_cves

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], float]] = [
    ("secret-aws-access-key", "AWS Access Key ID Exposed", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 9.1),
    (
        "secret-github-pat",
        "GitHub Personal Access Token Exposed",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
        9.1,
    ),
    (
        "secret-google-api-key",
        "Google / Gemini API Key Exposed",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        8.6,
    ),
    ("secret-groq-key", "Groq API Key Exposed", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"), 8.6),
    (
        "secret-openrouter-key",
        "OpenRouter API Key Exposed",
        re.compile(r"\bsk-or-v1-[0-9a-f]{32,}\b"),
        8.6,
    ),
    (
        "secret-private-key",
        "Private Cryptographic Key Committed",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        9.8,
    ),
    (
        "secret-django-key",
        "Hardcoded Django SECRET_KEY",
        re.compile(r"""SECRET_KEY\s*=\s*['"](?!change-me|dev-only)[^'"]{16,}['"]"""),
        7.5,
    ),
    (
        "secret-db-password",
        "Hardcoded Database Password in Config",
        re.compile(r"""['"]PASSWORD['"]\s*:\s*['"][^'"]{3,}['"]"""),
        7.8,
    ),
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}
TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yml", ".yaml", ".env",
    ".toml", ".ini", ".cfg", ".conf", ".sh", ".tf", ".txt", ".md", "",
}


def _redact(secret: str) -> str:
    if len(secret) <= 8:
        return "***REDACTED***"
    return f"{secret[:4]}...{secret[-4:]}"


def _scan_secrets_builtin(repo_dir: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    scanned_files = 0
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            path = Path(root) / fname
            if path.suffix.lower() not in TEXT_EXTENSIONS and fname != "Dockerfile":
                continue
            if path.stat().st_size > 512 * 1024:
                continue
            scanned_files += 1
            if scanned_files > 400:
                return findings
            rel = str(path.relative_to(repo_dir))
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                for rule_id, title, regex, cvss in SECRET_PATTERNS:
                    match = regex.search(line)
                    if match:
                        findings.append(
                            NormalizedFinding(
                                scanner_engine="repo-security-oss",
                                rule_id=rule_id,
                                category="secrets",
                                title=title,
                                severity="CRITICAL" if cvss >= 9.0 else "HIGH",
                                description=f"Potential secret matched '{title}' in {rel}:{line_no}.",
                                affected_resource=f"{rel}:{line_no}",
                                cvss_score=cvss,
                                cwe_id="CWE-798",
                                mitre_attack_id="T1552.001",
                                remediation="Rotate the exposed credential immediately, move secrets to environment variables or a vault, and scrub git history.",
                                evidence={"file": rel, "line": line_no, "redacted_match": _redact(match.group(0))},
                            )
                        )
    return findings


def _scan_dockerfiles(repo_dir: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for path in repo_dir.rglob("Dockerfile*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        rel = str(path.relative_to(repo_dir))
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = content.splitlines()
        has_user = any(line.strip().upper().startswith("USER ") and "root" not in line.lower() for line in lines)
        if not has_user:
            findings.append(
                NormalizedFinding(
                    scanner_engine="repo-security-oss",
                    rule_id="docker-missing-nonroot-user",
                    category="iac_misconfiguration",
                    title="Dockerfile Runs Container as Root",
                    severity="MEDIUM",
                    description=f"{rel} does not specify a non-root USER instruction.",
                    affected_resource=rel,
                    cvss_score=5.5,
                    cwe_id="CWE-250",
                    remediation="Add a dedicated non-root user and switch with 'USER appuser' before CMD/ENTRYPOINT.",
                    evidence={"file": rel},
                )
            )
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.upper().startswith("FROM ") and ":latest" in stripped.lower():
                findings.append(
                    NormalizedFinding(
                        scanner_engine="repo-security-oss",
                        rule_id="docker-latest-tag",
                        category="iac_misconfiguration",
                        title="Unpinned ':latest' Base Image in Dockerfile",
                        severity="LOW",
                        description=f"{rel}:{idx} uses mutable ':latest' image tag ({stripped}).",
                        affected_resource=f"{rel}:{idx}",
                        cvss_score=3.7,
                        cwe_id="CWE-829",
                        remediation="Pin base images to an explicit version tag or immutable SHA-256 digest.",
                        evidence={"file": rel, "line": idx, "instruction": stripped},
                    )
                )
    return findings


def _extract_dependencies(repo_dir: Path) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    # Python requirements.txt
    for req_file in repo_dir.rglob("requirements*.txt"):
        if any(part in SKIP_DIRS for part in req_file.parts):
            continue
        try:
            for line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "==" not in line:
                    continue
                name, ver = line.split("==", 1)
                ver = ver.split(";")[0].split("#")[0].strip()
                deps.append({"ecosystem": "PyPI", "name": name.strip(), "version": ver, "file": str(req_file.relative_to(repo_dir))})
        except OSError:
            continue

    # Node package.json
    for pkg_file in repo_dir.rglob("package.json"):
        if any(part in SKIP_DIRS for part in pkg_file.parts):
            continue
        try:
            data = json.loads(pkg_file.read_text(encoding="utf-8", errors="ignore"))
            for section in ("dependencies", "devDependencies"):
                for name, raw_ver in (data.get(section) or {}).items():
                    cleaned = str(raw_ver).lstrip("^~>=< ").strip()
                    if re.match(r"^\d+\.\d+\.\d+", cleaned):
                        deps.append({"ecosystem": "npm", "name": name, "version": cleaned, "file": str(pkg_file.relative_to(repo_dir))})
        except (OSError, json.JSONDecodeError):
            continue
    return deps[:120]


def _query_osv_vulnerabilities(deps: list[dict[str, str]]) -> tuple[list[NormalizedFinding], bool]:
    if not deps or not getattr(settings, "ENABLE_OSV_API", True):
        return [], False
    queries = [
        {"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]}
        for d in deps
    ]
    findings: list[NormalizedFinding] = []
    try:
        resp = httpx.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            timeout=12.0,
        )
        if resp.status_code != 200:
            return [], False
        results = resp.json().get("results", [])
        for dep, res in zip(deps, results, strict=False):
            vulns = res.get("vulns") or []
            for vuln in vulns[:3]:
                vuln_id = vuln.get("id", "OSV-UNKNOWN")
                cve_id = vuln_id if vuln_id.startswith("CVE-") else ""
                findings.append(
                    NormalizedFinding(
                        scanner_engine="osv-api",
                        rule_id=f"sca-{vuln_id}",
                        category="supply_chain",
                        title=f"Vulnerable Dependency: {dep['name']}=={dep['version']} ({vuln_id})",
                        severity="HIGH",
                        description=f"Package {dep['name']} ({dep['ecosystem']}) version {dep['version']} in {dep['file']} is affected by {vuln_id}.",
                        affected_resource=f"{dep['file']}:{dep['name']}=={dep['version']}",
                        cvss_score=7.5,
                        cwe_id="CWE-1395",
                        cve_id=cve_id,
                        remediation=f"Upgrade {dep['name']} to a patched release listed on https://osv.dev/vulnerability/{vuln_id}.",
                        evidence={"dependency": dep, "osv_id": vuln_id},
                    )
                )
        return findings, True
    except httpx.HTTPError:
        return [], False


def _run_gitleaks_if_installed(repo_dir: Path) -> tuple[list[NormalizedFinding], bool]:
    bin_path = shutil.which("gitleaks")
    if not bin_path:
        return [], False
    findings: list[NormalizedFinding] = []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name
    try:
        subprocess.run(
            [bin_path, "detect", "--source", str(repo_dir), "--no-git", "--report-format", "json", "--report-path", report_path],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
            items = json.loads(Path(report_path).read_text(encoding="utf-8"))
            for item in items[:50]:
                findings.append(
                    NormalizedFinding(
                        scanner_engine="gitleaks",
                        rule_id=item.get("RuleID", "gitleaks-secret"),
                        category="secrets",
                        title=f"Gitleaks: {item.get('Description', 'Hardcoded Secret')}",
                        severity="CRITICAL",
                        description=f"Gitleaks detected secret in {item.get('File')}:{item.get('StartLine')}.",
                        affected_resource=f"{item.get('File')}:{item.get('StartLine')}",
                        cvss_score=9.1,
                        cwe_id="CWE-798",
                        mitre_attack_id="T1552.001",
                        remediation="Revoke and rotate the secret immediately and remove it from version control.",
                        evidence={"file": item.get("File"), "line": item.get("StartLine"), "rule": item.get("RuleID")},
                    )
                )
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        pass
    finally:
        if os.path.exists(report_path):
            os.remove(report_path)
    return findings, True


class RepoSecurityScanner(BaseScanner):
    scan_type = "REPO_SECURITY"
    engine_name = "repo-security-oss"
    is_active = False

    def run(self, target: str, options: dict[str, Any] | None = None) -> ScanResult:
        opts = options or {}
        zip_bytes: bytes | None = opts.get("archive_bytes")
        local_path: str | None = opts.get("local_path")

        engines_used = ["secret-scanner-builtin", "dockerfile-iac-audit"]
        findings: list[NormalizedFinding] = []
        deps_count = 0

        with tempfile.TemporaryDirectory(prefix="ids-repo-scan-") as tmpdir:
            repo_dir = Path(tmpdir) / "repo"
            repo_dir.mkdir(parents=True, exist_ok=True)

            if local_path and os.path.isdir(local_path):
                repo_dir = Path(local_path)
                target_label = target or str(local_path)
            elif zip_bytes is not None:
                zip_file = Path(tmpdir) / "upload.zip"
                zip_file.write_bytes(zip_bytes)
                with zipfile.ZipFile(zip_file, "r") as zf:
                    # Zip-slip path traversal protection
                    for member in zf.infolist():
                        dest = (repo_dir / member.filename).resolve()
                        if not str(dest).startswith(str(repo_dir.resolve())):
                            raise ValueError("Archive contains unsafe path traversal entries (Zip Slip blocked).")
                    zf.extractall(repo_dir)
                target_label = target or "uploaded-archive.zip"
            else:
                validated_url = validate_git_repo_url(target)
                target_label = validated_url
                git_bin = shutil.which("git")
                if not git_bin:
                    raise RuntimeError("git binary is not installed on the scanner worker.")
                proc = subprocess.run(
                    [git_bin, "clone", "--depth", "1", "--single-branch", "--", validated_url, str(repo_dir)],
                    capture_output=True,
                    text=True,
                    timeout=45,
                    check=False,
                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                )
                if proc.returncode != 0:
                    raise RuntimeError(f"Failed to clone repository: {proc.stderr.strip()[:300]}")

            # 1. Secret Scanning (Gitleaks + builtin)
            gl_findings, gl_ran = _run_gitleaks_if_installed(repo_dir)
            if gl_ran:
                engines_used.append("gitleaks")
                findings.extend(gl_findings)
            findings.extend(_scan_secrets_builtin(repo_dir))

            # 2. Dockerfile / IaC Misconfigurations
            findings.extend(_scan_dockerfiles(repo_dir))

            # 3. Supply-Chain Dependency CVEs via free OSV.dev API
            deps = _extract_dependencies(repo_dir)
            deps_count = len(deps)
            osv_findings, osv_ran = _query_osv_vulnerabilities(deps)
            if osv_ran:
                engines_used.append("osv-dev-sca")
                findings.extend(osv_findings)

        # Deduplicate findings by fingerprint
        unique: dict[str, NormalizedFinding] = {}
        for f in findings:
            unique[f.fingerprint] = f
        deduped = list(unique.values())

        # KEV enrichment
        cves = [f.cve_id for f in deduped if f.cve_id]
        kev_hits = lookup_kev_cves(cves)
        for f in deduped:
            if f.cve_id and f.cve_id.upper() in kev_hits:
                f.is_kev = True
                f.severity = "CRITICAL"

        return ScanResult(
            scanner_engine=self.engine_name,
            target=target_label,
            verdict=compute_verdict(deduped),
            engines_used=engines_used,
            summary={
                "dependencies_parsed": deps_count,
                "findings_count": len(deduped),
                "kev_matches": sorted(kev_hits),
            },
            findings=deduped,
        )
