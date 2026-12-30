"""
Multi-Provider AI Gateway supporting:
- Google Gemini (OpenAI-compatible endpoint)
- OpenRouter
- Groq
- NVIDIA NIM
- Ollama (local self-hosted)
Plus a deterministic offline fallback when no provider key is configured.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx
from django.conf import settings
from pydantic import BaseModel, ValidationError

from .schemas import FindingTriageOutput, ScanSummaryOutput

logger = logging.getLogger(__name__)

PROVIDER_PRIORITY = ["gemini", "groq", "openrouter", "nvidia", "ollama"]


class AIProviderError(RuntimeError):
    """Raised when an LLM provider request fails or returns invalid structured JSON."""


def get_providers_status() -> list[dict[str, Any]]:
    configured = getattr(settings, "AI_PROVIDERS", {})
    default_provider = getattr(settings, "AI_DEFAULT_PROVIDER", "auto")
    statuses: list[dict[str, Any]] = []
    for key in PROVIDER_PRIORITY:
        cfg = configured.get(key, {})
        is_local = bool(cfg.get("local", False))
        has_key = bool(cfg.get("api_key")) if not is_local else True
        statuses.append(
            {
                "id": key,
                "label": cfg.get("label", key.title()),
                "model": cfg.get("model", ""),
                "configured": has_key,
                "is_local": is_local,
                "is_default": default_provider == key,
            }
        )
    return statuses


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    # Strip markdown code fences if present
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1)
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            text = text[start : end + 1]
    return json.loads(text)


def _call_openai_compatible[T: BaseModel](
    provider_id: str,
    cfg: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    schema_cls: type[T],
    *,
    model_override: str | None = None,
) -> tuple[T, str]:
    api_key = cfg.get("api_key", "")
    is_local = bool(cfg.get("local", False))
    if not is_local and not api_key:
        raise AIProviderError(f"Provider '{provider_id}' is not configured (missing API key).")

    base_url = cfg["base_url"].rstrip("/")
    model = (model_override or cfg.get("model") or "").strip()
    endpoint = f"{base_url}/chat/completions"

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    if provider_id == "openrouter":
        headers["HTTP-Referer"] = "https://ids-security-platform.local"
        headers["X-Title"] = "IDS Open-Source Security Platform"

    payload: dict[str, Any] = {
        "model": model,
        "temperature": 0.15,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    # Request JSON mode for providers that reliably support it
    if provider_id in {"gemini", "groq", "openrouter", "ollama"}:
        payload["response_format"] = {"type": "json_object"}

    try:
        resp = httpx.post(endpoint, headers=headers, json=payload, timeout=30.0)
        if resp.status_code >= 400:
            raise AIProviderError(
                f"{provider_id} returned HTTP {resp.status_code}: {resp.text[:300]}"
            )
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        parsed_dict = _extract_json_object(content)
        validated = schema_cls.model_validate(parsed_dict)
        return validated, model
    except (httpx.HTTPError, KeyError, IndexError, json.JSONDecodeError, ValidationError) as exc:
        raise AIProviderError(f"{provider_id} inference failed: {exc}") from exc


def invoke_structured_llm[T: BaseModel](
    *,
    requested_provider: str | None,
    system_prompt: str,
    user_prompt: str,
    schema_cls: type[T],
    model_override: str | None = None,
) -> tuple[T, str, str]:
    """
    Invoke the requested provider or walk the auto fallback chain.
    Returns (validated_model, provider_id, model_name).
    """
    providers_cfg = getattr(settings, "AI_PROVIDERS", {})
    chosen = (requested_provider or getattr(settings, "AI_DEFAULT_PROVIDER", "auto")).strip().lower()

    if chosen != "auto":
        if chosen not in providers_cfg:
            raise AIProviderError(
                f"Unknown AI provider '{chosen}'. Supported: {', '.join(PROVIDER_PRIORITY)} or 'auto'."
            )
        result, model_name = _call_openai_compatible(
            chosen,
            providers_cfg[chosen],
            system_prompt,
            user_prompt,
            schema_cls,
            model_override=model_override,
        )
        return result, chosen, model_name

    errors: list[str] = []
    for key in PROVIDER_PRIORITY:
        cfg = providers_cfg.get(key)
        if not cfg:
            continue
        if not cfg.get("local") and not cfg.get("api_key"):
            continue
        try:
            result, model_name = _call_openai_compatible(
                key, cfg, system_prompt, user_prompt, schema_cls
            )
            return result, key, model_name
        except AIProviderError as exc:
            logger.info("AI provider %s failed during auto-fallback: %s", key, exc)
            errors.append(str(exc))

    raise AIProviderError(
        "No configured AI provider succeeded. Configure GEMINI_API_KEY, GROQ_API_KEY, "
        "OPENROUTER_API_KEY, NVIDIA_API_KEY, or run local Ollama. "
        + (f"Details: {'; '.join(errors[:3])}" if errors else "")
    )


def deterministic_finding_fallback(finding) -> FindingTriageOutput:
    """Offline heuristic triage returned when no LLM API key / local Ollama is available."""
    refs = []
    if finding.cwe_id:
        cwe_num = finding.cwe_id.replace("CWE-", "")
        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe_num}.html")
    if finding.cve_id:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{finding.cve_id}")
    if finding.mitre_attack_id:
        refs.append(f"https://attack.mitre.org/techniques/{finding.mitre_attack_id.replace('.', '/')}/")

    return FindingTriageOutput(
        executive_summary=(
            f"[{finding.severity}] {finding.title} detected on {finding.affected_resource or 'target'} "
            f"by {finding.scanner_engine}."
        ),
        technical_impact=finding.description or "Security issue requires review and remediation.",
        false_positive_likelihood="LOW" if finding.severity in {"CRITICAL", "HIGH"} or finding.is_kev else "MEDIUM",
        false_positive_checks=[
            f"Confirm the affected resource ({finding.affected_resource or 'target'}) is in scope and reachable.",
            "Reproduce the finding manually or verify against server/repository configuration.",
        ],
        remediation_steps=[
            finding.remediation or "Apply vendor security patch or configuration hardening.",
            "Re-run the scan after deploying the fix to verify resolution.",
        ],
        code_or_config_fix="",
        references=refs,
    )


def deterministic_scan_summary_fallback(scan, findings: list) -> ScanSummaryOutput:
    sev_counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    if sev_counts["CRITICAL"] > 0:
        posture = "CRITICAL"
    elif sev_counts["HIGH"] > 0:
        posture = "ELEVATED"
    elif sev_counts["MEDIUM"] > 0:
        posture = "MODERATE"
    else:
        posture = "LOW"

    priorities = [
        f"[{f.severity}] {f.title} ({f.affected_resource})"
        for f in findings
        if f.severity in {"CRITICAL", "HIGH"}
    ][:5]
    quick_wins = [
        f.remediation for f in findings if f.remediation
    ][:4]

    return ScanSummaryOutput(
        executive_summary=(
            f"{scan.scan_type} assessment of {scan.target} finished with verdict {scan.verdict}: "
            f"{sev_counts['CRITICAL']} Critical, {sev_counts['HIGH']} High, {sev_counts['MEDIUM']} Medium, "
            f"{sev_counts['LOW']} Low findings."
        ),
        risk_posture=posture,  # type: ignore[arg-type]
        top_priorities=priorities or ["No Critical/High findings detected."],
        quick_wins=quick_wins or ["Maintain continuous monitoring and scheduled scans."],
    )
