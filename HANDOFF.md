# Engineering Handoff — IDS Web Platform

**Date:** 30 Dec 2026 · **Code snapshot:** Apr 2025 (`ids-backend-master`, `ids-site-frontend-master`; no git history in this copy)
**Audience:** the next developer or team taking ownership of the project.
**Companion doc:** [README.md](README.md), which covers setup, the API reference and the architecture.

---

## 1. TL;DR

* **What it is:** a Django REST + Vite/Bootstrap web app. It works as a personal **Intrusion Detection & Vulnerability Scanning** dashboard. Logged-in users can check a URL's reputation (DNS + VirusTotal), scan files for malware (VirusTotal), port-scan a host (nmap), and run an OWASP "Security Misconfiguration" style web scan. Results are stored in PostgreSQL and shown as charts.
* **Maturity:** academic/prototype. The **core flows work end-to-end**: login, URL inspection, file scan, dashboard charts and profile. Several advertised features are **UI placeholders or aren't connected to their backend yet**: port-scan page, security headers, SQLi, crypto, repo scan, reports, and forgot-password/OTP.
* **No automated tests, no CI for the app, no production config.** Secrets are hard-coded, and some endpoints leak data (see §5).
* **Fix first (about 1 day):** missing migrations, registration field mismatch (`phone` vs `mobile_number`), the `Login.html` vs `login.html` casing, the `createsuperuser` → `is_staff` trap, and crash paths in the vulnerability scanner (§4.1).

---

## 2. Purpose & product scope

From `AboutUs.html`, the stated objective is to *"detect intrusions, vulnerabilities, and misconfigurations across web, system, and network environments in real time… automated scanning and immediate threat mitigation."*

What the code actually implements:

| Capability | Implemented in | Status |
|---|---|---|
| JWT auth, registration, roles (admin/user), profile + avatar, soft-delete/restore, password reset mail | `accounts` | ✅ Works (backend). ⚠ frontend registration is broken (§4.1) |
| URL reputation: DNS records, reverse DNS, VirusTotal domain/URL/IP | `intrusion_net.URLInspectionViewSet` + `utils/virustotal_api_scan.py` | ✅ Works, wired to the UI |
| File malware check: SHA-256 lookup, upload to VT if unknown | `intrusion_net.FileScanViewSet` | ✅ Works, wired to `malware.html` |
| Port scan / intrusion flag (nmap `-sV -Pn`) | `intrusion_net.URLScanViewSet.create` | ✅ Backend works · ❌ no UI calls it |
| Security headers (nmap NSE script) | `URLScanViewSet.security_headers_scan` | ✅ Backend · ❌ no UI |
| Web misconfiguration scanner (9 checks, CVSS/CWE) | `vulnerability_scanner.ScanSecurityMisconfigurationViewSet` | ⚠ Backend works on "nice" targets, crashes on others (§4.1) · ❌ no UI |
| Default-credential brute force (Selenium) | `check_default_web_credentials` | 💤 Code exists, disabled in `create()` |
| Dashboards | `chart/combined/` → `index.html` | ✅ User dashboard works · ⚠ admin dashboard is template demo data |
| Reports + PDF | `report.html` / `report.js` | ❌ Broken (wrong script path and wrong API URL) |
| Contact us | `accounts.ContactusAPIView` | ✅ via Vite proxy only |
| SQL injection, cryptographic failure, repository scanning | `sql.html`, `crypto.html`, `repo.html` | ❌ Placeholders. No backend exists |
| Real-time / async scanning (Celery + Redis) | settings only | ❌ Not implemented |

---

## 3. How the code is organized (orientation)

### 3.1 Backend (`ids-backend-master/`)

| Module | Key files | Notes |
|---|---|---|
| `IDS/` | [settings.py](ids-backend-master/IDS/settings.py), [urls.py](ids-backend-master/IDS/urls.py) | Installed apps: `accounts`, `intrusion_net`, `vulnerability_scanner`. `intrusion_detection` and `intrusion_system` are commented out |
| `accounts/` | [models.py](ids-backend-master/accounts/models.py), [views.py](ids-backend-master/accounts/views.py), [serializers.py](ids-backend-master/accounts/serializers.py) | `BaseModel` (soft delete) is imported by **every** other app's models. `UserLoginView` subclasses dj-rest-auth `LoginView` to return `{user, access_token, refresh_token}` |
| `intrusion_net/` | [views.py](ids-backend-master/intrusion_net/views.py), [models.py](ids-backend-master/intrusion_net/models.py) | Three viewsets plus two chart views. Calls `utils.virustotal_api_scan` and `python-nmap` / `subprocess nmap` |
| `vulnerability_scanner/` | [views.py](ids-backend-master/vulnerability_scanner/views.py) (1,100 lines) | All checks are **methods on the ViewSet**. `create()` runs them one after another and saves each finding as a `Vulnerability` row |
| `vulnerability_scanner/vulnerability_types/security_misconfigurations.py` | — | An older, function-based **duplicate** of the checks. Imported nowhere |
| `utils/virustotal_api_scan.py` | — | `query_dns`, `reverse_lookup`, `check_virustotal_{domain,ip,url_hash,uploaded_file}`, `inspect_url` |
| `utils/charts.py` | — | Throwaway matplotlib script that makes an HTTP call **at import time**. Never import it |
| `intrusion_system/views.py` | — | Orphan. Imports `.models` and `utils.dns_scan`, neither of which exists |
| `intrusion_detection/` | — | Empty app skeleton |
| `site-frontend/` | — | Stale copy of frontend layouts/assets. `TEMPLATES.DIRS` and `STATICFILES_DIRS` point here, but no view renders these templates (and they use Nunjucks syntax) |
| `vulnerability_scanner/tests.py` | — | Not tests: a pasted copy of the models without imports, so test discovery will error |

**Request flow for a URL inspection:**
`intrusion.js` → `POST /api/intrusion-net/url-scan/ {url}` → `URLInspectionViewSet.create` → `inspect_url()` does 6 DNS queries, then 3 VirusTotal calls plus 1 per A record, plus reverse DNS → status is `unsafe` if VT's domain `malicious > 0` → saves `URLInspection` → returns the JSON. The frontend dumps the raw JSON into the card.

**Request flow for a vulnerability scan:**
`POST /api/vulnerability-scanner/scanner/ {target_url}` → `create()` → resolves the IP → creates `Scan(RUNNING)` → runs `check_unpublished_urls_and_sensitive_files`, `check_security_headers`, `check_server_info_in_html`, `check_open_ports` (18 TCP ports, 1 s timeout each), `check_advanced_errors`, `check_directory_traversal` (about 20 payloads), `check_server_version`, `check_outbound_connection` → saves a `Vulnerability` per finding → `Scan(COMPLETED)`. All of this runs synchronously and typically takes 30–90 s.

### 3.2 Frontend (`ids-site-frontend-master/`)

* The Mazer 2.3.1 admin template, built with **Vite + vite-plugin-nunjucks**. Every `src/*.html` is a page entry. Pages `{% extends 'src/layouts/horizontal.html' %}` (user top-nav) or `master.html` (admin sidebar).
* **The project's own code lives in** `src/assets/static/js/pages/`: `intrusion.js`, `intrusion/malware.js`, `intrusion/intrusion_charts.js`, `incpection-charts.js` (sic), `charts.js`, `login.js`, `captcha.js`, `user-login.js`, `user-register.js`, `account_profile.js`, `dashboard_profile.js`, `report.js`, `auth/forgot-password.js`. Everything else is template or vendor code.
* There's no framework and no state management. Each page loads plain scripts, reads `access_token` from `localStorage` and calls the API with `fetch`/`axios`. Axios comes from a CDN.
* `react-router-dom` is in `package.json` but unused.

---

## 4. Known issues

### 4.1 Blocking / high-impact bugs

| # | Area | Problem | Location | Suggested fix |
|---|---|---|---|---|
| B1 | DB | `intrusion_net` migration 0001 only creates `URLInspection` (with old `unsafe/safe` choices). `URLScan` and `FileInspection` have no migration. `vulnerability_scanner` has **no migrations at all** | `intrusion_net/migrations/`, `vulnerability_scanner/migrations/` | `makemigrations intrusion_net vulnerability_scanner` and commit the files |
| B2 | Register | Frontend sends `phone`, but the API requires `mobile_number`, so every UI sign-up fails with 400 | [user-register.js:27](ids-site-frontend-master/src/assets/static/js/pages/user-register.js#L27), [login.js:227](ids-site-frontend-master/src/assets/static/js/pages/login.js#L227) | Rename the key to `mobile_number`. Also show `error.response.data` field errors, because `detail` is empty for validation errors |
| B3 | Routing | The file is `Login.html`, but the redirects, the logout link and `error-403.html` point to `/login.html`. That's a 404 on Linux/case-sensitive hosts (the original dev was on macOS) | [index.html:83](ids-site-frontend-master/src/index.html#L83), [intrusion.js:23](ids-site-frontend-master/src/assets/static/js/pages/intrusion.js#L23), [malware.js:14](ids-site-frontend-master/src/assets/static/js/pages/intrusion/malware.js#L14), [horizontal.html:111](ids-site-frontend-master/src/layouts/horizontal.html#L111) | Rename `Login.html` → `login.html` |
| B4 | Admin | `User.save()` forces `is_staff = (role == 'admin')` and `role` defaults to `user`, so `createsuperuser` produces a superuser who **can't log into `/admin/`** | [accounts/models.py:105-110](ids-backend-master/accounts/models.py#L105-L110) | Set `role='admin'` in `create_superuser`, or only derive `is_staff` when `is_superuser` is False |
| B5 | Vuln scan | `check_security_headers` and `check_open_ports` return `None` when nothing is found, so `findings.extend(None)` raises `TypeError` and returns a 500. The `Scan` row stays `RUNNING` forever | [views.py:567](ids-backend-master/vulnerability_scanner/views.py#L567), [views.py:623](ids-backend-master/vulnerability_scanner/views.py#L623) | Always `return findings` (a list). Wrap each check in try/except and set `scan_status='ERROR'` on failure |
| B6 | Vuln scan | `target_url.startswith()` is called before the `if not target_url` check, so a missing field causes an `AttributeError` (500). `socket.gethostbyname` failures are unhandled too | [views.py:930-937](ids-backend-master/vulnerability_scanner/views.py#L930-L937) | Validate input first and handle DNS errors |
| B7 | Vuln scan | `scanner/default-web-credentials/` and `scanner/sensitive-files/` map HTTP methods to helpers with the wrong signatures (`detect_login_page(driver, base_url)`, `check_unpublished…(target_url)`), so they always error | [vulnerability_scanner/urls.py:17-18](ids-backend-master/vulnerability_scanner/urls.py#L17-L18) | Remove these routes, or add proper `@action` wrappers that read `request.data` |
| B8 | Auth | Typo `'DEFAULT_AUTHENTICATION_CLASS'` (needs `CLASSES`) means views without explicit `authentication_classes` (`VulnerabilityStatisticsView`, `VulnerabilityChartView`, `ScanVulnerabilityView`) **reject JWT**. `charts.html` and `intrusion_charts.html` (`incpection-charts.js`, which sends no token) therefore get 401/403 | [settings.py:162](ids-backend-master/IDS/settings.py#L162) | Fix the key and send the Bearer token from `incpection-charts.js` |
| B9 | Reports | `report.html` loads `report.js` from the wrong path, and that script fetches the non-existent `/api/app/intrusion-net/scan/` with no token (and `URLScanViewSet` has no `list` anyway) | [report.html:29](ids-site-frontend-master/src/report.html#L29), [report.js:76](ids-site-frontend-master/src/assets/static/js/pages/report.js#L76) | Point it to `assets/static/js/pages/report.js`, fetch `GET /api/intrusion-net/url-scan/` with auth, and wrap the page in the layout |
| B10 | Install | `mitmproxy-macos==0.5.2` in requirements only has macOS wheels, so `pip install` fails on Linux/Windows | [requirements.txt:79](ids-backend-master/requirements.txt#L79) | Remove it (see §6) |
| B11 | Docker | The frontend Dockerfile uses `node:16` (Vite 5 needs ≥ 18) and runs `npm run dev`, which never exits and produces no `dist/` | [Dockerfile](ids-site-frontend-master/Dockerfile) | `node:20`, `npm ci && npm run build` |

### 4.2 Functional gaps & inconsistencies

* **Pages aren't wired to their features.** `port.html`, `security.html`, `vulnerability_scan.html`, `sql.html`, `crypto.html` and `repo.html` all load `intrusion.js`, which calls **URL inspection**. They should call, respectively, `POST /intrusion-net/scan/`, `POST /intrusion-net/scan/security_headers_scan/` and `POST /vulnerability-scanner/scanner/`. SQLi, crypto and repo have no backend at all.
* **Status vocabulary is inconsistent:** `URLInspectionViewSet.create` saves `unsafe`, while the model choices, `FileInspection`, `URLScan` and the dashboard JS use `intruded`. As a result, malicious URL inspections **don't show up as intruded** on the dashboard ([intrusion_net/views.py:30](ids-backend-master/intrusion_net/views.py#L30) vs `intrusion_charts.js`). `InspectionChartsView` expects `unsafe` too. Pick one value, ideally `safe` / `intruded`, and migrate existing data.
* **The URL verdict only uses the VT domain stats.** URL-hash and IP verdicts are fetched but ignored. The orphan `intrusion_system/views.py` has a better aggregation (domain + URL + file) worth porting.
* **The results UI is raw JSON.** `intrusion.js` and `malware.js` print `JSON.stringify(data)` into the page.
* **The admin dashboard** (`admin-index.html`, `dashboard.js`) is Mazer demo content ("Followers", "Saved Post", fake charts). It has no admin-specific API (user list, all scans, contact messages).
* **The role guard is client-side only.** The stray `<script>` at the end of `index.html` ([line 91](ids-site-frontend-master/src/index.html#L91)) references an undefined `response`, so it's dead code. Nothing stops a normal user opening `admin-index.html`. That's acceptable only because the APIs aren't role-restricted either, which is a problem of its own.
* **Logout doesn't log out.** It's a plain link to `login.html`: tokens stay in `localStorage` and the refresh token isn't blacklisted. Call `POST /api/auth/logout/ {refresh}` and clear the storage.
* **No token refresh** except in the unused `charts.js`. Users are silently broken after 30 minutes. Add an axios/fetch wrapper that refreshes on 401 using `/dj-rest-auth/token/refresh/`.
* **The captcha is cosmetic.** It's generated client-side and stored in `localStorage`, so the server never verifies it. The Google reCAPTCHA script is loaded but unused.
* **Forgot password / OTP** is UI only (`/api/verify-otp/` is commented out and doesn't exist). The backend does support email reset via `/api/auth/user/password/reset/`.
* `ContactUs.html` uses a relative `/api/...` URL, so it only works under the Vite dev proxy. It also calls `contactForm.reset()` on an undefined variable ([line 142](ids-site-frontend-master/src/ContactUs.html#L142)) and gives the user no feedback.
* `FileInspection.uploaded_file` is never saved; only the VT result is kept. That's arguably desirable for malware samples, but it should be decided deliberately.
* `check_server_version` compares versions **as strings** (`"2.4.9" < "2.4.58"` is False). Use `packaging.version`. `KNOWN_LATEST_VERSIONS` is static and already stale.
* The `security_findings` counter in `chart-data/` looks for `"Outbound Connection Allowed"`, but the scanner emits `"Outbound Connections to Internet Allowed"`, so that bucket is always 0.
* `affected_resource` is sometimes a **list**, stored in a `TextField` as its Python `repr`.
* `datetime.now()` (naive) is used with `USE_TZ=True`, which triggers RuntimeWarnings. Use `django.utils.timezone.now`.
* The VirusTotal URL id is computed as `sha256(raw_url)`. VT expects the canonicalized URL (or its base64url id), so lookups often 404 for URLs without a trailing slash.
* There are no request timeouts on most `requests.get` calls in the scanner. One slow target can tie up a worker indefinitely.

---

## 5. Security review (must address before any non-local deployment)

> [!CAUTION]
> This is a security tool that **actively attacks third-party hosts on request** and currently has **no authorization model**. Treat the items below as release blockers.

| Severity | Issue | Where |
|---|---|---|
| Critical | **Hard-coded secrets:** `SECRET_KEY`, DB password `1234`, `DEBUG=True` | [settings.py:24-27, 131](ids-backend-master/IDS/settings.py#L24) |
| Critical | **Open scanning proxy (SSRF):** any authenticated user (and sign-up is open) can make the server nmap-scan, port-probe and directory-traversal-probe **any host, including internal/private IPs** (`127.0.0.1`, `10.x`, cloud metadata `169.254.169.254`) | `intrusion_net/views.py`, `vulnerability_scanner/views.py` |
| High | Command execution with a user-supplied hostname: `subprocess.run(["nmap", …, hostname])`. It uses list form, so there's no shell injection, but a hostname starting with `-` is parsed **as an nmap option** (argument injection). The same applies to `nm.scan(hosts=hostname)` | `URLScanViewSet` |
| High | **Data isolation:** scan results have no owner, and every `ModelViewSet` exposes list/retrieve/update/**delete** of *all users'* scans to any logged-in user | `url-scan/`, `file-scan/`, `scanner/` |
| High | `GET /api/auth/contact-us/` is `AllowAny`, so **anyone can read every contact message** (names, emails, phone numbers) | [accounts/views.py:129](ids-backend-master/accounts/views.py#L129) |
| High | `ProfileRestoreAPIView` overrides `get_object()` and skips object permission checks, so any user can restore any profile by id | [accounts/views.py:99-118](ids-backend-master/accounts/views.py#L99) |
| High | `User.has_perm()` always returns True, so every staff user is effectively a superuser in Django admin | [accounts/models.py:100](ids-backend-master/accounts/models.py#L100) |
| Medium | Soft-deleted users can still log in (`User.objects` is `CustomUserManager`, which doesn't filter `is_deleted`, and `is_active` stays True) | `accounts` |
| Medium | `CORS_ALLOW_ALL_ORIGINS=True` with `CORS_ALLOW_CREDENTIALS=True`; `CSRF_COOKIE_SAMESITE='None'` with `CSRF_COOKIE_SECURE=False` | settings |
| Medium | JWTs live in `localStorage`, so any XSS steals them. The frontend writes API data with `innerHTML` (`intrusion.js`, `account_profile.js`), which is an XSS vector if scan results contain HTML | frontend |
| Medium | No rate limiting or throttling. A single user can exhaust the VirusTotal quota or start unlimited long nmap scans (DoS) | DRF settings |
| Low | Verbose errors (`str(e)`) returned to clients. Debug `print`s and `console.log(access_token)` in production code | various |
| Low | Sample personal images committed in `media/profile_pics/` | repo |

**Recommended baseline:** move secrets to env; make `DEBUG` env-driven; add a `user` FK to all scan models and filter querysets by `request.user`; validate targets (resolve, then reject private, loopback, link-local and reserved ranges; reject hostnames starting with `-`); restrict active scanning to admins or a verified allow-list of domains; add DRF throttling; make contact-us create-only for anonymous users; fix the restore permission; and remove `has_perm → True`.

---

## 6. Dependencies

* `requirements.txt` pins **about 190 packages**, most of them unused leftovers from experiments: Flask, mitmproxy, wapiti3, sslyze, pyTenable, python-gvm, scapy, pyshark, matplotlib, seaborn, plotly, pandas, sendgrid, ldap3 and more.
* It contains **both `django-dotenv` and `python-dotenv`**, which provide the same `dotenv` module. `manage.py` calls `dotenv.load_dotenv()` (python-dotenv API), so if django-dotenv overwrites it, startup fails. Keep only `python-dotenv`.
* `wsgi.py` / `asgi.py` don't load `.env`, so under gunicorn/uvicorn, `VIRUSTOTAL_API_KEY` and the SMTP variables will be missing.
* **Minimal set** actually imported by the running apps (derived from the imports; *verify before committing*):

```text
Django==5.1.5
djangorestframework==3.15.2
djangorestframework_simplejwt==5.4.0
dj-rest-auth==7.0.1
django-allauth==65.3.1
django-cors-headers==4.7.0
psycopg2-binary==2.9.10
python-dotenv==1.0.1
certifi
requests==2.32.3
dnspython==2.6.1
python-nmap==0.7.1
beautifulsoup4==4.12.3
pillow==11.1.0
celery==5.4.0              # imported at module level in vulnerability_scanner/views.py (could be removed with the import)
selenium==4.29.0           # same; only needed for default-credential check
webdriver-manager==4.0.2   # same
```

* **System binaries:** `nmap` (required for port and header scans); Chrome/Chromium (only if the default-credentials check is re-enabled; `ChromeDriverManager().install()` downloads a driver at runtime, which needs internet access). `nikto` and `wapiti` are referenced only in commented-out code.
* **Frontend:** Node ≥ 18. Both `yarn.lock` and npm scripts exist; the Mazer CI uses Yarn. Many template dependencies (tinymce, summernote, quill, ckeditor, filepond, dragula, …) are copied into `assets/extensions` on build even though the project pages don't use them.

---

## 7. Environments & deployment status

| Item | Status |
|---|---|
| Local dev | ✅ Documented in README §5 |
| Docker (backend) | ❌ No Dockerfile / compose |
| Docker (frontend) | ❌ Broken Dockerfile (B11) |
| CI | ❌ Only inherited Mazer workflows (`demo.yml` deploys the template to a `docs` branch with GitHub Pages, `release.yml`, `stale.yml`). Remove or replace them |
| Production settings | ❌ None: no `ALLOWED_HOSTS`, `STATIC_ROOT`, HTTPS settings, gunicorn, or env-based config |
| API base URL | ❌ `http://127.0.0.1:8000` is hard-coded in about 15 places. Introduce a single `config.js` (or `import.meta.env.VITE_API_URL`) |

**Suggested target topology:** Nginx serves the frontend `dist/` and reverse-proxies `/api`, `/admin`, `/media` and `/dj-rest-auth` to gunicorn (Django). Postgres stays as the database. A Celery worker plus Redis runs scans asynchronously. Run nmap in an isolated worker container with egress controls.

---

## 8. Testing status

* **There are no automated tests.** `accounts/tests.py` and `intrusion_net/tests.py` are empty, and `vulnerability_scanner/tests.py` is broken pasted code (delete it).
* No sample data or fixtures.
* **Suggested minimum suite:**
  1. Auth: register, login, profile GET/PATCH, soft delete and restore permission.
  2. `url-scan` and `file-scan` with `requests` mocked (use `responses` or `requests-mock`) for VT success, 404 and 429 responses.
  3. `scan/` with `nmap.PortScanner` mocked.
  4. Each vulnerability check, run against a local test HTTP server, including the "no findings" path (which catches B5).
  5. Chart endpoints with fixtures.
* Safe manual targets: `scanme.nmap.org` (nmap's official test host), `badssl.com` (referenced in the code comments), and a local DVWA/Juice Shop container.

---

## 9. Prioritized TODO / roadmap

### P0: make it run cleanly (≈1–2 days)
1. Generate and commit the missing migrations (B1).
2. Fix the registration payload key (B2) and the `Login.html` casing (B3).
3. Fix superuser creation and `is_staff` (B4).
4. Make every scanner check return a list, add per-check try/except, and validate input and DNS errors (B5, B6). Remove the broken routes (B7).
5. Fix the `DEFAULT_AUTHENTICATION_CLASSES` typo and send the token from `incpection-charts.js` (B8).
6. Trim `requirements.txt` (B10, §6) and keep only `python-dotenv`.
7. Unify the status values (`safe` / `intruded`) across the models, views and JS.

### P1: security baseline (≈3–5 days)
8. Move secrets and config to env; add a `settings/prod.py`.
9. Add an owner (`user` FK) to all scan models and filter by `request.user`; admins see everything.
10. Add target validation and an SSRF guard, block nmap argument injection, and restrict active scans (admin-only or a verified allow-list).
11. DRF throttling (per-user scan quota) and VT 429 handling with backoff.
12. Fix the contact-us read access, the profile-restore permission and `has_perm`. Block login for soft-deleted users.
13. Tighten CORS/CSRF, remove `innerHTML` with untrusted data, and remove token logging.

### P2: complete the product (≈1–2 weeks)
14. Wire `port.html` → `/intrusion-net/scan/`, `security.html` → `/scan/security_headers_scan/`, and `vulnerability_scan.html` → `/vulnerability-scanner/scanner/`, with proper result rendering (tables, severity badges) instead of raw JSON.
15. Move long scans to **Celery** tasks. Return `scan_id` immediately and poll or stream the status (`QUEUED` → `RUNNING` → `COMPLETED` / `ERROR` already exist in the model).
16. Fix and finish the reports page (B9), with server-side history per user and PDF export.
17. A real admin dashboard: users, scans, contact messages and system stats.
18. Proper logout (blacklist plus storage clear) and automatic token refresh.
19. Implement SQLi, crypto (TLS config via `sslyze`, which is already in requirements) and repo-scanning backends, or remove those pages.
20. Server-side captcha (reCAPTCHA verify) and the email/OTP password-reset UI.

### P3: engineering hygiene
21. Delete the dead code: `intrusion_system/`, `intrusion_detection/`, `site-frontend/`, `utils/charts.py`, `security_misconfigurations.py` (or make it *the* implementation and slim the ViewSet), `accounts/templates/accounts/index.html`, commented-out blocks, the `.idea/` folders, committed `__pycache__`, and the sample media.
22. Extract the scanner checks into a `scanners/` service module (pure functions returning finding dicts) so they can be unit-tested and called from Celery.
23. Centralize the frontend API client (one base URL, auth header, refresh, error handling).
24. Add tests (§8), GitHub Actions CI (lint, tests, build), and Dockerfiles plus `docker-compose.yml` (db, redis, api, worker, web).
25. Replace the inherited Mazer README/CONTRIBUTING/workflows with project-specific ones.

---

## 10. Gotchas & tribal knowledge

* **VirusTotal free tier = 4 requests/min and 500/day.** One URL inspection uses **3 + N(A-records)** VT calls, so two inspections in a row can hit 429. The code treats non-200 responses as "no data", so the verdict silently becomes `safe`.
* The **file scan uploads unknown files to VirusTotal**, where they become available to VT's community and partners. Never scan confidential files.
* `nmap -sV -Pn` against a full host can take **minutes**, and the HTTP request blocks the whole time. Use generous client and proxy timeouts, or switch to Celery.
* Port-scan "intrusion" logic means *any open port other than 22/25/53/80/443 → `intruded`*. It's a heuristic, not real intrusion detection.
* "Safe" vs "unsafe" vulnerability scans in `chart-data/` is defined as *≤ 2 findings = safe*. That's an arbitrary threshold.
* `UserLoginView` returns **HTTP 201** on login (not 200). The frontend doesn't care, but API clients might.
* Login is by **username** (`ACCOUNT_AUTHENTICATION_METHOD="username"`), even though the old Django template asks for an email.
* `User.objects` (custom manager) **includes** soft-deleted users, while `Profile.objects` **excludes** them.
* The `.idea/` config shows the original environment was PyCharm with a Python 3.12 venv at `~/PycharmProjects/IDS/venv` on macOS.
* Vite config runs a **second `build()` at import time** (it compiles `assets/js/app.js` to `dist/assets/compiled/js/app.js`), so even `yarn dev` writes to `dist/`.

---

## 11. Handoff checklist

- [ ] Get access to (or rotate) the VirusTotal API key and the Gmail app password used previously.
- [ ] Rotate the Django `SECRET_KEY` and the DB password.
- [ ] Put the code under git (this copy has no `.git`) and push to the team remote.
- [ ] Complete the P0 items in §9 and confirm the README §5 setup works on a clean machine.
- [ ] Decide product scope: which placeholder pages (SQLi / crypto / repo) to build or drop.
- [ ] Decide the authorization policy for active scanning (who may scan what).
- [ ] Remove the sample personal media from `media/profile_pics/`.
