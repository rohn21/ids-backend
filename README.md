# AegisIDS — Open-Source, AI-Native Security Posture & Threat Triage Platform

> **Phase 1 MVP (Refactored):** 100% open-source scanning engines (zero VirusTotal dependency), SSRF & domain-ownership enforcement, multi-provider AI Security Copilot (**Google Gemini**, **OpenRouter**, **Groq**, **NVIDIA NIM**, and local **Ollama**), SARIF 2.1.0 + HTML reporting, and a modern React 19 + TypeScript security console.

| Component | Directory | Stack |
|---|---|---|
| Backend API & Workers | [`ids-backend-master/`](ids-backend-master) | Python 3.12 · `uv` · Django 5.1 · DRF · SimpleJWT · `drf-spectacular` · Celery + Redis · PostgreSQL (`pgvector`) / SQLite dev |
| Frontend Console | [`ids-site-frontend-master/`](ids-site-frontend-master) | React 19 · TypeScript · Vite 6 · Tailwind CSS v4 · Recharts · Lucide |
| Deployment | [`docker-compose.yml`](docker-compose.yml) | Postgres (`pgvector:pg16`) · Redis · optional ClamAV · Gunicorn API · Celery Worker & Beat · Nginx SPA |

---

## 1. Phase 1 Capabilities

| Module | Open-Source Engines Used | Endpoints |
|---|---|---|
| **Auth, RBAC & Audit Trail** | JWT (access + rotating blacklisted refresh), per-user tenant isolation, immutable `AuditLog` | `/api/auth/register/`, `/login/`, `/logout/`, `/token/refresh/`, `/me/`, `/audit-logs/` |
| **Asset Inventory & Verification** | SSRF/CIDR guard (blocks private/loopback/metadata IPs & CLI arg injection), DNS TXT (`_ids-verify.<domain>`) & HTTP `/.well-known/ids-verify.txt` ownership verification | `/api/assets/`, `/api/assets/<id>/verify/`, `/approve/` |
| **Open-Source Threat Intel** | Local synced DB from **URLhaus**, **OpenPhish**, **ThreatFox**, and **CISA KEV** (zero per-scan API rate limits) | `/api/threat-intel/stats/`, `/lookup/`, `/sync/`, `/indicators/` |
| **URL & Domain Intel Scan** | `dnspython` (A/AAAA/MX/TXT/NS/CNAME + SPF/DMARC), reverse DNS, RDAP, local threat feeds | `POST /api/scans/` (`scan_type=URL_INTEL`) |
| **Zero-Trust Malware Triage** | **ClamAV (`clamd`)** + YARA/static rules + magic-byte extension spoofing + entropy + hash-only lookup (**files never uploaded to 3rd-party services**) | `POST /api/scans/` (`scan_type=FILE_MALWARE`) |
| **Web, TLS & Port Exposure** | TLS/X.509 audit, HTTP security headers, server version (`packaging.version`), sensitive files, stack traces, **Nmap** (or bounded socket probe), **Nuclei**, CISA KEV correlation | `POST /api/scans/` (`scan_type=WEB_EXPOSURE`, active — requires verified asset or allowlist) |
| **Repo & Supply-Chain Scan** | **Gitleaks** + built-in redacted secret scanner, Dockerfile IaC audit, **OSV.dev** free SCA vulnerability lookup | `POST /api/scans/` (`scan_type=REPO_SECURITY`, HTTPS Git URL or ZIP archive) |
| **Findings, Reports & OpenAPI** | Deduplicated `Finding` lifecycle (`OPEN`/`TRIAGED`/`FALSE_POSITIVE`/`ACCEPTED_RISK`/`RESOLVED`), **SARIF 2.1.0**, printable HTML/PDF report, Swagger UI | `/api/findings/`, `/api/scans/<id>/sarif/`, `/report/`, `/api/dashboard/`, `/api/docs/` |
| **Multi-Provider AI Copilot** | **Google Gemini**, **OpenRouter**, **Groq**, **NVIDIA NIM**, and local **Ollama** with prompt-injection XML sandboxing & Pydantic v2 validation | `/api/ai/providers/`, `/api/ai/findings/<id>/triage/`, `/api/ai/scans/<id>/summary/` |

---

## 2. Quick Start (Local Development)

### Backend (`uv` + Python 3.12)

```bash
cd ids-backend-master
cp .env.example .env
# Optional: add any free/test AI key(s): GEMINI_API_KEY, GROQ_API_KEY, OPENROUTER_API_KEY, NVIDIA_API_KEY

uv sync --python 3.12 --extra dev
uv run python manage.py migrate
uv run python manage.py sync_threat_feeds --baseline-only   # or omit flag to pull live OSS feeds
uv run python manage.py runserver 127.0.0.1:8000
```

OpenAPI Swagger Docs: **http://127.0.0.1:8000/api/docs/**

### Frontend (React + TypeScript + Vite)

```bash
cd ids-site-frontend-master
npm install
npm run dev
```

Open the Security Console: **http://localhost:5173**

### Docker Compose (Full Stack)

```bash
docker compose up --build
# Add ClamAV daemon with: docker compose --profile full up --build
```

Console will be served on **http://localhost:8080** and API on **http://localhost:8000**.

---

## 3. Running Tests & Linters

```bash
# Backend lint + tests
cd ids-backend-master
uv run ruff check accounts assets threat_intel scanners scans ai_copilot IDS tests
uv run pytest

# Frontend typecheck + production build
cd ../ids-site-frontend-master
npm run build
```

---

## 4. Configuring Multi-Provider AI Copilot

Set one or more keys in `ids-backend-master/.env`:

```env
AI_DEFAULT_PROVIDER=auto      # auto | gemini | groq | openrouter | nvidia | ollama
GEMINI_API_KEY=...
GROQ_API_KEY=...
OPENROUTER_API_KEY=...
NVIDIA_API_KEY=...
OLLAMA_BASE_URL=http://127.0.0.1:11434
```

You can also switch providers live per finding or scan directly from the UI dropdown. When no key is configured and Ollama is offline, `auto` mode degrades cleanly to a deterministic offline heuristic summary without failing.

> [!CAUTION]
> Active scans (`WEB_EXPOSURE`) only run against verified domains (DNS TXT / `/.well-known/ids-verify.txt`), admin-approved assets, or hosts explicitly listed in `ACTIVE_SCAN_ALLOWLIST` (default: `scanme.nmap.org`). Private/loopback/cloud-metadata IPs are always blocked.
