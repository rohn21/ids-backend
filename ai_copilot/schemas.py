from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class FindingTriageOutput(BaseModel):
    executive_summary: str = Field(..., min_length=5, max_length=1200)
    technical_impact: str = Field(..., min_length=5, max_length=1500)
    false_positive_likelihood: Literal["LOW", "MEDIUM", "HIGH"] = "LOW"
    false_positive_checks: list[str] = Field(default_factory=list)
    remediation_steps: list[str] = Field(default_factory=list)
    code_or_config_fix: str = Field(default="", max_length=3000)
    references: list[str] = Field(default_factory=list)


class ScanSummaryOutput(BaseModel):
    executive_summary: str = Field(..., min_length=5, max_length=1500)
    risk_posture: Literal["LOW", "MODERATE", "ELEVATED", "CRITICAL"] = "MODERATE"
    top_priorities: list[str] = Field(default_factory=list)
    quick_wins: list[str] = Field(default_factory=list)
