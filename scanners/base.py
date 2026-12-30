"""
Unified Scanner Plugin Contract and SARIF/OCSF-aligned Pydantic v2 Finding Schemas.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
Verdict = Literal["SAFE", "SUSPICIOUS", "VULNERABLE", "MALICIOUS"]

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class NormalizedFinding(BaseModel):
    scanner_engine: str
    rule_id: str
    category: str
    title: str
    severity: Severity
    description: str
    affected_resource: str = ""
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe_id: str = ""
    cve_id: str = ""
    mitre_attack_id: str = ""
    is_kev: bool = False
    remediation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.scanner_engine}|{self.rule_id}|{self.affected_resource}|{self.title}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ScanResult(BaseModel):
    scanner_engine: str
    target: str
    verdict: Verdict
    engines_used: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    findings: list[NormalizedFinding] = Field(default_factory=list)


def compute_verdict(findings: list[NormalizedFinding], *, is_malware_scan: bool = False) -> Verdict:
    if not findings:
        return "SAFE"
    max_sev = max(SEVERITY_ORDER[f.severity] for f in findings)
    if is_malware_scan:
        if max_sev >= SEVERITY_ORDER["HIGH"]:
            return "MALICIOUS"
        if max_sev >= SEVERITY_ORDER["MEDIUM"]:
            return "SUSPICIOUS"
        return "SAFE"
    if max_sev >= SEVERITY_ORDER["HIGH"]:
        return "VULNERABLE"
    if max_sev >= SEVERITY_ORDER["MEDIUM"]:
        return "SUSPICIOUS"
    return "SAFE"


class BaseScanner(ABC):
    scan_type: str = ""
    engine_name: str = ""
    is_active: bool = False

    @abstractmethod
    def run(self, target: str, options: dict[str, Any] | None = None) -> ScanResult:
        """Execute scan and return normalized ScanResult."""
