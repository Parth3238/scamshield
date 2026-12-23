# ScamShield

[![CI](https://github.com/Parth3238/scamshield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Parth3238/scamshield/actions/workflows/ci.yml)

**Paste a suspicious link, message, UPI ID or QR image. Get the warning signs back in plain words.**

ScamShield is for ordinary people — not security experts — who get a scary "account blocked" text, a too-good prize offer, or a QR code from a stranger and want a second opinion before paying or sharing an OTP. It checks the input against a set of fixed, explainable rules and returns a risk score (0–100), a verdict (safe / suspicious / dangerous), and a list of findings in simple language.

No AI decides the score. Every point comes from a named rule you can read in `backend/app/services/` and `backend/app/rules/`.

## Disclaimer

ScamShield gives **risk signals, not guarantees**. A "safe" verdict means
"no warning signs found" — it can never prove that a link, message, UPI ID,
or QR code is safe. Do not use it as your only protection before paying
money or sharing OTPs/PINs, and do not present its output as a security
certification of anything.

## Features

- **Link / message / UPI / QR checks** (`POST /api/scan`, `POST /api/scan/qr`) with SSRF-safe fetching (private IPs blocked, redirects re-validated, DNS-rebinding pinning, 1 MB / 5 s limits).
- **Community reports** (`POST /api/reports`) with duplicate detection, official-domain protection, and rate limits.
- **Trending campaigns & search** (`GET /api/campaigns/trending`, `/api/campaigns/search`) built only from admin-approved reports; UPI IDs masked in public output.
- **Admin moderation queue** (`GET /api/admin/reports`, approve/reject) — approving a report feeds the `KNOWN_BAD_INDICATOR` rule.
- **Developer API keys** (`POST/GET/DELETE /api/keys`, per-key usage) with per-minute/daily sliding-window limits and `X-API-Key` auth on scan/report endpoints.
- **Domain-age check** via RDAP (`rdap.org`), cached 7 days (failures 1 hour), max 2 lookups per scan.
- **Accounts with secure auth**: argon2 passwords, JWT in an httpOnly SameSite=Lax cookie, generic login errors, login rate limiting.
- **Optional AI explanations**: backend-only GroqCloud generation grounded in retrieved knowledge and the saved scan; AI never sets or changes the score or verdict.
- **Hardened HTTP layer**: security headers, allow-list CORS (default empty — the frontend proxies `/api`), 6 MB / 20 KB body limits, production docs switch-off, generic 500s with error IDs, JSON request logs with secret scrubbing.
- **Next.js frontend** (App Router): checker, history, report form, trending + search, API-keys dashboard with one-time key display, admin page, mobile-friendly and keyboard-accessible.

## Tech stack

| Layer      | Technology | Notes |
|------------|-----------|-------|
| Frontend   | Next.js 16 (App Router, TypeScript), React 19 | `/api/*` rewritten to the backend, cookie auth, no `localStorage` tokens |
| Backend    | FastAPI (Python 3.12), Uvicorn | Typed schemas, dependency-injected fakes for tests |
| Database   | **PostgreSQL 16** (via `docker-compose.yml`) | Via SQLAlchemy 2 + Alembic migrations; plain `sqlite:///./scamshield.db` still works for local dev without Docker |
| Auth crypto| argon2-cffi (passwords), PyJWT HS256 (sessions) | API keys stored as SHA-256 hashes only |
| QR / images| OpenCV (`opencv-python-headless`), Pillow, NumPy | 5 MB file cap, 25 MP pixel cap, metadata stripped |
| RDAP       | httpx to `rdap.org` | 3 s timeout, 200 KB cap, ≤2 https-only redirects |
| Tests      | pytest (backend, 279 tests), Vitest + Testing Library (frontend) | No real internet in tests |
| Scanners   | pip-audit, npm audit, bandit (dev) | CI fails on new advisories; time-boxed exceptions are documented in `.github/workflows/ci.yml` |

## How it works

## Screenshots

![Checker](docs/images/checker.png)
![Scam link result](docs/images/result-link.png)
![Scam message result](docs/images/result-message.png)

1. The browser talks only to Next.js. `/api/*` requests are proxied to `http://127.0.0.1:8000`, so the httpOnly login cookie works without CORS.
2. `POST /api/scan` identifies the caller (login cookie, `X-API-Key`, or anonymous IP) and enforces that identity's rate limit.
3. String analyzers run first (URL / message / UPI rules — pure functions, no network).
4. For links, `safe_fetch` resolves the host once, blocks non-public IPs, connects to a validated IP (original hostname kept in `Host`/TLS SNI), follows ≤5 redirects with re-validation, streams ≤1 MB.
5. RDAP domain age (≤2 lookups, cached) can add `DOMAIN_VERY_NEW` / `DOMAIN_NEW`.
6. `calculate_score` dedups findings by rule, sums severities, adds combination bonuses, caps at 100 → verdict (≤30 safe, ≤60 suspicious, else dangerous).
7. The scan (with PII redacted) is saved; the response carries findings, notes, and rate-limit headers.

Details: `docs/architecture.md`. Rule reference: `docs/scoring.md`. Threats: `docs/threat-model.md`.

## Run it locally on Windows (PowerShell)

Prereqs: Python 3.12 (python.org, tick **Add python.exe to PATH**), Node.js 20+.

**Backend** (from the `backend/` folder):
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
$env:SECRET_KEY = "a-random-string-at-least-32-characters-long"
.venv\Scripts\python.exe -m alembic upgrade head
.venv\Scripts\python.exe scripts\reindex_knowledge.py --curated-only
.venv\Scripts\python.exe -m uvicorn app.main:app --reload --no-proxy-headers --env-file .env
```
Shortcuts live in `backend/scripts/`: `setup_dev.ps1`, `run_backend.ps1`, `test.ps1`, `migrate.ps1`.

The knowledge base must be indexed before AI explanations can cite retrieved
guidance. Run `python scripts/reindex_knowledge.py` (or `--curated-only`) after
migrations; `setup_dev.ps1` and Docker Compose do this automatically. Use the
admin endpoints `GET /api/admin/knowledge/status` and
`POST /api/admin/knowledge/reindex` to inspect or refresh it later. The
reindex is idempotent; it indexes only curated documents and currently
approved community reports. Curated documents use an optional local
`sentence-transformers` model when installed, and otherwise the built-in
deterministic lexical embedder (no download).

AI explanations are optional and remain disabled unless both
`AI_EXPLAIN_ENABLED=true` and `GROQ_API_KEY` are set in `backend/.env`.
`GROQ_MODEL` selects the GroqCloud model (the example uses
`openai/gpt-oss-20b`) and `GROQ_TIMEOUT_SECONDS` optionally sets the request
timeout (20 seconds by default, maximum 120). The backend launcher loads
`backend/.env` when present; a root `.env` is not loaded by the local backend
launcher. For Docker Compose, set these values in the root `.env`, which
Compose uses to pass them to the backend container. Never put the API key in
`frontend/.env` or browser code.

**Frontend** (from the `frontend/` folder):
```powershell
npm install
npm run dev
```
Open `http://localhost:3000`. The API stays at `http://127.0.0.1:8000`.

**Tests:**
```powershell
# backend (from backend/)
.venv\Scripts\python.exe -m pytest
# frontend (from frontend/)
npm test; npm run lint; npm run build
```

**First admin — no default admin accounts exist:**
```powershell
# from backend/, SECRET_KEY must be set
.venv\Scripts\python.exe scripts/create_admin.py admin@example.com
```
You will be asked for a password (10–128 chars). Log in with it: the Admin link appears.

## Screenshots (placeholders)

- `docs/screenshots/check.png` — checker with verdict card *(to add)*
- `docs/screenshots/trending.png` — trending scams list *(to add)*
- `docs/screenshots/api-keys.png` — one-time key display *(to add)*

## Disclaimer

ScamShield gives **risk signals, not guarantees**. A "safe" verdict means
"no warning signs found" — it can never prove a link, message, UPI ID, or QR
code is safe. A "dangerous" verdict means "many warning signs found" — it is
not proof of fraud. Always verify through a trusted channel before paying,
sharing an OTP, or installing anything. Do not use this tool as the only
protection for money decisions, and do not present its output as a security
certification.

## Limitations (honest)

- **Heuristics, not proof.** A "safe" verdict means "no warning signs found", never "this is safe". Old domains are never called safe; brand-new domains only add suspicion.
- **Local dev is SQLite + single process.** Without Docker, the app uses a local SQLite file and the rate limiter is in-memory: with two server processes each counts separately. The compose stack fixes both (PostgreSQL + Redis).
- **No full Public Suffix List.** `get_registered_domain` handles common two-part suffixes (`co.in`, `co.uk`…) but is wrong for suffixes like `github.io` or `s3.amazonaws.com`.
- **Fetching has edges.** IP pinning stops DNS rebinding, but there is no outbound firewall; a compromised site could still proxy to internal hosts. QR decode needs a clear image (≤5 MB, ≤25 MP).
- **RDAP coverage varies.** Some TLDs/registries answer slowly or not at all → "could not check age" note, no finding.
- **Community data needs moderators.** Reports stay invisible until an admin approves them; trending reflects reviewer throughput.
- **Rate limits need Redis in multi-process setups.** The compose stack counts limits in Redis; without `REDIS_URL` each server process counts separately.

## Roadmap (planned, not built)

- **CI** (lint + pytest + vitest + pip-audit + bandit on every change).
- **Deployment** (HTTPS, `ENVIRONMENT=production`, `COOKIE_SECURE=true`, real `SECRET_KEY` management).
