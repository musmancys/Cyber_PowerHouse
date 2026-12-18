# Cyber PowerHouse

**Hybrid Enterprise SOC Security Command Center — 6 Parallel Specialist Reviewers, Real-Time SSE Telemetry, AI Security Analyst, & Fix-and-Verify Remediation**

> **Passive & Defensive Only:** Cyber PowerHouse inspects uploaded source/archives, GitHub repos, and public HTTP responses safely. It enforces explicit permission consent, DNS-pinned SSRF protection, archive safety caps, HMAC-signed reports, and prompt-injection isolation.

---

## Screenshots & Demo Placeholders

- **Animated Terminal Boot & Command Center Overview:** `<!-- placeholder: docs/assets/demo-overview.gif -->`
- **Live Scan Monitor & 6 Specialist Reviewers:** `<!-- placeholder: docs/assets/demo-live-scan.png -->`
- **Reports, Score Trends, Scan Diff & Fix-Verify Loop:** `<!-- placeholder: docs/assets/demo-reports-diff.png -->`
- **Ask the Analyst (English / اردو):** `<!-- placeholder: docs/assets/demo-analyst-chat.png -->`

---

## Architecture

```mermaid
flowchart TB
  UI["Hybrid SOC Web UI / CLI"] -->|"Consent + Target"| Safety["Safety Layer (SSRF Pinned-IP, Ownership Nonce, Zip-Slip, RateLimit, Consent)"]
  Safety --> Orch["Async Orchestrator + SSE Heartbeat"]
  Orch -->|"Optional Opt-In Deep Mode"| Plan["AI Planner"]
  Plan --> A1["1. ReconMapper (Surface, JS, Open Redirect)"]
  Orch --> A1
  A1 --> A2["2. TransportAndCookieAnalyst (TLS, Headers, CORS Reflection, Cookies)"]
  A1 --> A3["3. CodeInspector (Python AST, Multi-Lang SAST, OWASP LLM Top 10)"]
  A1 --> A4["4. SecretsAndSupplyChain (Secrets, Entropy, Typosquat, OSV.dev, CycloneDX VEX)"]
  A1 --> A5["5. InfraAndThreatHunter (Docker, K8s, GHA, Terraform, OpenAPI, CAA/DKIM, YARA)"]
  A1 --> A6["6. AuthPrivacyCompliance (Auth Flows, PII Logging, GDPR)"]
  A2 & A3 & A4 & A5 & A6 --> Dedupe["Deduplication + CVSS 3.1 + Optional EPSS/KEV + MITRE Chains"]
  Dedupe -->|"Optional Opt-In Deep Mode"| Critic["High/Critical Critic Pass"]
  Dedupe --> Synth["Lead Analyst Synthesizer (<= 2 Default LLM Calls)"]
  Critic --> Synth
  Synth --> Sign["HMAC Result Signer & Secret Masker"]
  Sign --> Reports["Simple (EN/UR + Role Views), Expert, PDF, SARIF, CycloneDX VEX, .patch, Badge"]
  Sign --> Verify["Fix & Verify Re-Scan Loop + Scan Diff Trends"]
  Sign --> Guide["Ask the Analyst (Untrusted-Data Delimiters, EN/UR)"]
```

See [docs/architecture.md](docs/architecture.md), [docs/TOKEN_BUDGET.md](docs/TOKEN_BUDGET.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/API_ENDPOINTS.md](docs/API_ENDPOINTS.md) for deep technical details.

---

## Quick Start

### 1. Local Development (Python 3.12+)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
# Edit .env and configure your LLM_PROVIDER, LLM_API_KEY, and LLM_MODEL (or Ollama/LM Studio)

python run.py
```

Open **http://127.0.0.1:8000** in your browser.

### 2. Docker (Non-Root Container with HEALTHCHECK)

```bash
docker build -t cyberpowerhouse .
docker run --rm -p 8000:8000 --env-file .env cyberpowerhouse
```

### 3. CLI Scanner & Benchmark Harness

```bash
python -m cli.runner --mode code --path samples/vulnerable_app
python -m cli.benchmark --markdown
```

---

## Configuration (`.env.example`)

| Variable | Default | Description |
| --- | --- | --- |
| `LLM_PROVIDER` | `openai` | Primary provider: `anthropic`, `openai`, `gemini`, `ollama`, `lmstudio` |
| `LLM_API_KEY` | `""` | API key for hosted providers (never logged or returned by APIs) |
| `LLM_MODEL` | `gpt-4o-mini` | Primary synthesis model |
| `LLM_MODEL_FAST` | `""` | Optional cheaper/faster model for triage & previews |
| `LLM_BASE_URL` | `""` | Custom OpenAI-compatible or local base URL (`http://localhost:11434/v1`) |
| `LLM_FALLBACK_MODEL` | `""` | Same-provider fallback model on 429/5xx timeouts |
| `LLM_FALLBACK_PROVIDER` | `""` | Optional second fallback provider |
| `LLM_SCAN_TOKEN_BUDGET` | `25000` | Per-scan token cap |
| `LLM_SESSION_TOKEN_BUDGET` | `100000` | Session-wide token cap |
| `LLM_MAX_CONCURRENCY` | `3` | Max concurrent outbound LLM calls |
| `RATE_LIMIT_PER_MIN` | `20` | Per-IP rate limit on scan/chat requests |
| `MAX_UPLOAD_MB` | `25` | Upload cap locally (`4` MB automatically in Vercel serverless mode) |
| `AGENT_TIMEOUT_SECONDS` | `25` | Per-agent execution timeout |
| `SIGNING_SECRET` | `""` | HMAC-SHA256 secret for scan reports & badges (auto-generated ephemeral key if unset) |
| `OWNERSHIP_NONCE_TTL_SECONDS` | `3600` | Expiry TTL for single-session nonce ownership verification tokens |
| `SSE_HEARTBEAT_SECONDS` | `15` | Periodic SSE heartbeat interval for long connections |
| `ENABLE_EXTRA_PASSIVE_CHECKS` | `true` | CORS reflection, open redirect, GHA/K8s, CAA/DKIM, typosquat, entropy, LLM Top 10 |
| `ENABLE_EPSS_KEV` | `false` | Optional cached FIRST EPSS & CISA KEV lookup (graceful offline fallback) |
| `ENABLE_DEEP_MODE` | `false` | Opt-in AI planner & High/Critical critic pass |
| `ENABLE_CYDX_VEX` | `true` | Enrich CycloneDX 1.5 SBOM with licenses & VEX vulnerability links |
| `ENABLE_LOCAL_LLM` | `false` | Allow keyless local OpenAI-compatible servers (`ollama`, `lmstudio`) |

---

## API Overview

Core endpoints support both SQLite-backed sessions (scoped via `HttpOnly` `cph_session` cookie) and stateless `sessionStorage` payloads for Vercel serverless deployments:

- `GET /api/health` & `GET /api/status` — DB health, HMAC signing state, token budgets, feature flags (never exposes keys).
- `POST /api/scan/start` & `POST /api/scan/stream` — Consent-gated 6-agent code, website, or full scans (with opt-in `deep_mode`).
- `GET /api/scan/estimate-tokens` — Pre-scan token & call estimate for standard vs Deep Mode.
- `GET/POST /api/scans/diff` — Compare two scans (`new`, `fixed`, `regressed`, `score_delta`).
- `POST /api/scan/verify-fixes` — Re-scan patched code or apply safe single-line `fix_diff` preview to measure before/after score deltas.
- `GET/POST /api/scan/{id}/export/{json|markdown|sarif|sbom|pdf|patch}` — Signed exports (`X-CyberPowerHouse-Signature`, `X-Scan-Verified`).
- `POST /api/guide/chat` & `/stream` — Ask the Analyst (English / اردو) with untrusted-data prompt hardening.

Full route documentation: [docs/API_ENDPOINTS.md](docs/API_ENDPOINTS.md).

---

## Safety & Ethics Model

1. **Consent Gate:** Every scan must declare explicit ownership or testing permission (`consent=true`), enforced server-side.
2. **Ownership Verification:** Sensitive path probing runs only after domain ownership verification via meta tag, `/.well-known/cyberpowerhouse-verify.txt`, or DNS TXT (`_cyberpowerhouse-verify` / nonce token with TTL or backward-compatible legacy token).
3. **SSRF & DNS Rebinding Defense:** Hostnames resolve once and connect via a pinned-IP `httpx` transport preserving `Host` and TLS SNI; redirect hops re-validate; streaming downloads abort immediately past `max_bytes`.
4. **Untrusted Data & Secret Isolation:** User code/logs fed to LLMs are wrapped in `<SCAN_FINDINGS trust='untrusted_data_only'>` / `<UNTRUSTED_SCAN_DATA>` delimiters and stripped of credential patterns via `mask_secrets()`.
5. **No Offensive Actions:** Purely passive/defensive checks — zero credential testing, brute forcing, or active exploitation payloads.

---

## Benchmark Summary

Measured via `python -m cli.benchmark --markdown` (see [docs/BENCHMARK.md](docs/BENCHMARK.md) for category breakdown and external OWASP Juice Shop / DVWA / NodeGoat instructions):

| Sample Target | Mode | Score | Grade | Findings |
| --- | --- | ---: | :---: | ---: |
| `samples/vulnerable_app` | `code` | 16 | F | 33 |
| `samples/vulnerable_site` | `website` | 39 | F | 21 |
| `samples/clean_app` | `code` | 100 | A | 0 |
