# AGENTS.md — AI & Developer Guide for AegisIDS

## Architecture Overview
- **Backend (`ids-backend-master/`)**: Django 5.1 + DRF + SimpleJWT + `drf-spectacular` + Celery/Redis + Pydantic v2.
  - `accounts/`: Custom `User`, `Profile`, `ContactUs`, RBAC permissions (`IsAdminRole`, `IsOwnerOrAdmin`), immutable `AuditLog`.
  - `assets/`: `Asset` inventory, DNS TXT / HTTP `.well-known` ownership verification, centralized SSRF & CLI arg-injection guard (`assets/policy.py`).
  - `threat_intel/`: Local open-source IOC DB (`URLhaus`, `OpenPhish`, `ThreatFox`, `CISA KEV`) + Celery Beat hourly sync.
  - `scanners/`: `BaseScanner` plugin contract (`scanners/base.py`) + 4 engines in `scanners/engines/` (`url_intel.py`, `malware.py`, `web_exposure.py`, `repo_scan.py`).
  - `scans/`: Unified `ScanJob` + deduplicated `Finding` models, Celery task runner, SARIF 2.1.0 + HTML report exporters, dashboard analytics.
  - `ai_copilot/`: Multi-provider OpenAI-compatible gateway (`gemini`, `groq`, `openrouter`, `nvidia`, `ollama` + deterministic fallback) with XML prompt-injection sandboxing (`ai_copilot/sanitizer.py`) and Pydantic v2 output validation.
- **Frontend (`ids-site-frontend-master/`)**: React 19 + TypeScript (strict) + Vite 6 + Tailwind CSS v4 + Recharts + Lucide.

## Non-Negotiable Security Rules
1. Never bypass `validate_network_target()` or `check_active_scan_authorization()` for network/active scans.
2. Never upload user files to external third-party scanning APIs (hash-only lookups only).
3. Never interpolate user-supplied targets into shell strings; always pass subprocess lists with `--` before targets.
4. Always wrap untrusted scan artifacts in `<untrusted_evidence>` via `ai_copilot/sanitizer.py` before sending to any LLM.
5. Keep every user-facing queryset scoped to `owner=request.user` unless the caller is an admin.

## Verification Commands
```bash
# Backend
cd ids-backend-master
uv run ruff check accounts assets threat_intel scanners scans ai_copilot IDS tests
uv run pytest -v

# Frontend
cd ids-site-frontend-master
npm run build
```
