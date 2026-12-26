# 🛡️ Cyber PowerHouse

**A passive, defensive security command center: six specialist reviewers scan your code or website in parallel, stream live progress to a dashboard, and hand you a scored report with fixes you can verify.**

[![CI](https://github.com/<your-username>/<your-repo>/actions/workflows/ci.yml/badge.svg)](https://github.com/<your-username>/<your-repo>/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12+-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688.svg)
![Tests](https://img.shields.io/badge/tests-132%20passing-brightgreen.svg)
![License](https://img.shields.io/badge/license-MIT-lightgrey.svg)

> **Passive and defensive only.** Cyber PowerHouse reads source code, archives, public GitHub repos and public HTTP responses. It never exploits, brute-forces, or tests credentials. Every scan requires explicit consent that you own the target or have permission to test it.

**The app is deployed on vercel: https://cyber-power-house.vercel.app/ **
---

## Table of contents

1. [What it does](#what-it-does)
2. [Screenshots](#screenshots)
3. [How it works](#how-it-works)
4. [Quick start](#quick-start)
5. [Using it: UI, CLI and CI](#using-it-ui-cli-and-ci)
6. [What it detects](#what-it-detects)
7. [Reports and exports](#reports-and-exports)
8. [Configuration](#configuration)
9. [API overview](#api-overview)
10. [Safety model](#safety-model)
11. [Benchmark](#benchmark)
12. [Project structure](#project-structure)
13. [Testing and CI](#testing-and-ci)
14. [Deployment](#deployment)
15. [Limitations](#limitations)
16. [Responsible use and license](#responsible-use-and-license)

---

## What it does

Give it a **website URL**, a **public GitHub repository**, a **ZIP upload**, or **pasted code**. Six reviewers run in parallel with error isolation, and a synthesis stage turns their findings into one report.

- **Six specialist reviewers** covering the attack surface, transport and cookies, code, secrets and supply chain, infrastructure, and authentication and privacy.
- **Live scan console** streamed over Server-Sent Events, with heartbeat and `Last-Event-ID` reconnect.
- **Deterministic scoring and grade (A to F).** The score never depends on an AI call, so the same input always gives the same result.
- **Attack-chain correlation** that links findings into Entry, Foothold, Pivot, Impact paths, mapped to MITRE ATT&CK.
- **Fix-and-verify loop.** Export a unified `.patch`, re-scan, and see before/after score and which findings were resolved.
- **Scan history and diff.** Compare any two scans: new, fixed and regressed findings, plus score delta and trend.
- **Ask the analyst.** A streaming AI chat grounded in your scan results, in English or اردو.
- **Token-efficient AI.** A normal scan makes **at most 2 LLM calls**. Explanations, diffs and translations are generated on demand and cached.
- **Works with** Anthropic, OpenAI, Gemini, or local OpenAI-compatible servers (Ollama, LM Studio).

---

## Screenshots

Add your own captures to `docs/assets/` and uncomment the lines below.

<!--
![Command center overview](docs/assets/demo-overview.gif)
![Live scan monitor](docs/assets/demo-live-scan.png)
![Reports, trends and diff](docs/assets/demo-reports-diff.png)
![Ask the analyst](docs/assets/demo-analyst-chat.png)
-->

---

## How it works

```mermaid
flowchart TB
  UI["Web UI / CLI"] -->|"Consent + Target"| Safety["Safety layer<br/>SSRF pinned-IP, ownership, upload caps, rate limit, consent"]
  Safety --> Orch["Async orchestrator + SSE"]
  Orch --> A1["1. ReconMapper"]
  A1 --> A2["2. Transport and Cookie"]
  A1 --> A3["3. CodeInspector"]
  A1 --> A4["4. Secrets and Supply Chain"]
  A1 --> A5["5. Infra and Threat Hunter"]
  A1 --> A6["6. Auth, Privacy and Compliance"]
  A2 & A3 & A4 & A5 & A6 --> Dedupe["Dedupe, CVSS 3.1, optional EPSS/KEV, MITRE mapping"]
  Dedupe --> Synth["Lead analyst synthesis (at most 2 LLM calls)"]
  Synth --> Sign["HMAC signing + secret masking"]
  Sign --> Reports["Reports: Simple, Expert, PDF, SARIF, SBOM, patch, badge"]
  Sign --> Verify["Fix-and-verify + scan diff"]
  Sign --> Chat["Ask the analyst"]
```

**Design choices worth knowing**

- **Detection is rule-based and deterministic.** The AI explains and prioritizes findings; it does not decide whether something is vulnerable. That keeps results reproducible and cheap.
- **ReconMapper runs first**, then the other five reviewers run concurrently. A failure or timeout in one reviewer never stops the others.
- **Optional Deep Mode** (off by default) adds an AI planner and a critic pass over High and Critical findings, with a token estimate shown before the scan starts.

More detail: [`docs/architecture.md`](docs/architecture.md), [`docs/TOKEN_BUDGET.md`](docs/TOKEN_BUDGET.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Quick start

**Requirements:** Python 3.12+ and an API key for one AI provider (or a local Ollama / LM Studio server). Scanning works without AI; explanations, summaries and chat need it.

### Local

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>

python -m venv .venv
# Windows PowerShell:  .\.venv\Scripts\Activate.ps1
# Linux / macOS:       source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env        # then edit .env (see Configuration)

python run.py
```

Open **http://127.0.0.1:8000**.

> **Never commit `.env`.** It is already in `.gitignore`. Keep real keys only in your local `.env`, and use obviously fake placeholders in docs and tests.

### Docker

```bash
docker build -t cyberpowerhouse .
docker run --rm -p 8000:8000 --env-file .env cyberpowerhouse
```

The image runs as a **non-root user** and includes a `HEALTHCHECK` on `/api/health`.

### Try it without a target

Use **Try a sample project** or **Try the sample website** in the UI. They scan the bundled intentionally vulnerable samples, entirely in-process.

---

## Using it: UI, CLI and CI

### Web UI

Start a new assessment and pick **Website**, **GitHub**, **Upload**, or **Paste code**. Tick the consent box, then watch the reviewers work in the live console. Results include severity-grouped findings, attack chains, a threat model, a fix roadmap (Fix Now, This Week, Later), and one-click exports. Keyboard shortcuts: `/` opens the analyst, `N` starts a new scan.

### CLI

```bash
python -m cyberpowerhouse scan ./my-project --fail-on High
```

Scans a local directory and exits non-zero if any finding at or above `--fail-on` exists (`Critical`, `High` (default), `Medium`, `Low`). The same entry point is available as `python -m cli.runner scan <path>`.

### GitHub Actions gate

A ready-to-copy workflow is in [`docs/github-action-ci.yml`](docs/github-action-ci.yml):

```yaml
- name: Run CyberPowerHouse Scan
  run: python -m cyberpowerhouse scan . --fail-on High
```

---

## What it detects

| Reviewer | Examples of what it checks |
| --- | --- |
| **Recon Mapper** | Exposed JS source maps, verbose stack traces and debug errors, version banners, sensitive HTML comments, missing `security.txt`, open-redirect indicators in links and forms |
| **Transport and Cookie** | Missing or weak CSP, HSTS, X-Frame-Options, `nosniff`; TLS version and certificate expiry; per-cookie flag analysis; mixed content; CORS wildcard, wildcard with credentials, and arbitrary-origin reflection |
| **Code Inspector** | SQL injection, OS command injection, unsafe `eval`/`exec`, insecure deserialization, unsafe `yaml.load`, XXE, SSRF sinks, weak hashes, debug mode, client-side DOM sinks, OWASP LLM Top 10 indicators |
| **Secrets and Supply Chain** | Hardcoded secrets by pattern, high-entropy strings, committed `.env` files, secrets in live client JS, vulnerable dependencies (local rules and live OSV.dev), typosquat heuristics, suspicious npm install scripts, missing SRI, outdated jQuery |
| **Infra and Threat Hunter** | Dockerfile (root user, `:latest`), Docker Compose privileged containers, Kubernetes (root, `hostPath`, no resource limits), Terraform (public S3 ACL, world-open security groups), GitHub Actions (`write-all`, unpinned actions, `pull_request_target`, echoed secrets), OpenAPI without auth, BOLA/IDOR hints, SPF, DMARC, DKIM and CAA DNS checks, exposed sensitive files, malware and backdoor signatures |
| **Auth, Privacy and Compliance** | Missing CSRF tokens, password forms over HTTP, JWT `none` or disabled verification, plaintext password handling, PII in logs, trackers without visible consent |

Each finding carries severity, confidence, CWE and OWASP mapping where applicable, a CVSS 3.1 vector, evidence (with secrets masked), impact, remediation and, where possible, a fix diff. CVE findings can optionally be enriched with EPSS and CISA KEV data.

Extra checks (CORS reflection, open redirect, GitHub Actions, Kubernetes, DNS, typosquat, entropy, LLM Top 10) can be switched off with `ENABLE_EXTRA_PASSIVE_CHECKS=false`.

---

## Reports and exports

| Format | Purpose |
| --- | --- |
| **Simple report** | Plain-language summary with Executive, Developer and Auditor views; English or اردو |
| **Expert JSON / Markdown** | Full machine-readable and human-readable results |
| **PDF** | Shareable report |
| **SARIF** | Upload to GitHub Code Scanning or other tools |
| **CycloneDX 1.5 SBOM** | Components with licenses and VEX links to vulnerabilities |
| **Unified `.patch`** | All suggested fix diffs in one file for the fix-and-verify loop |
| **SVG badge** | Embeddable security grade |

Exports and badges are **HMAC-signed** (`X-CyberPowerHouse-Signature`, `X-Scan-Verified`), so a forged result can be detected.

---

## Configuration

Copy `.env.example` to `.env`. Defaults below match the code.

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8000` | Server port |
| `LLM_PROVIDER` | `gemini` in `.env.example` (required) | `anthropic`, `openai`, `gemini`, `ollama` or `lmstudio` |
| `LLM_API_KEY` | empty | Provider key. Never logged or returned by any API |
| `LLM_MODEL` | `gemini-2.0-flash` in `.env.example` | Main model for synthesis and chat |
| `LLM_MODEL_FAST` | `gemini-2.0-flash-lite` in `.env.example` | Cheaper model for triage |
| `LLM_FALLBACK_MODEL` | `gemini-2.0-flash-lite` in `.env.example` | Same-provider fallback on 429 or 5xx |
| `LLM_BASE_URL` | empty | Custom OpenAI-compatible endpoint, e.g. `http://localhost:11434/v1` |
| `LLM_FALLBACK_PROVIDER`, `LLM_FALLBACK_API_KEY`, `LLM_FALLBACK_BASE_URL`, `LLM_FALLBACK_MODEL_NAME` | empty | Optional second-provider fallback (e.g. Groq) |
| `LLM_MAX_CONCURRENCY` | `2` | Concurrent outbound LLM calls |
| `LLM_SCAN_TOKEN_BUDGET` | `25000` | Token cap per scan |
| `LLM_SESSION_TOKEN_BUDGET` | `100000` | Token cap per session |
| `MAX_UPLOAD_MB` | `10` (`4` on Vercel) | Upload size cap |
| `MAX_UPLOAD_FILES` | `200` | Max extracted files per archive |
| `SCAN_COOLDOWN_SECONDS` | `60` | Cooldown before rescanning the same target |
| `RATE_LIMIT_PER_IP_DAILY` | `50` | Scans per IP per day |
| `SCAN_HISTORY_TTL_HOURS` | `24` | How long session scan history is kept |
| `AGENT_TIMEOUT_SECONDS` | `25` | Per-reviewer timeout |
| `SIGNING_SECRET` | empty | HMAC key for reports and badges. Set a long random value for stable signatures across restarts |
| `OWNERSHIP_NONCE_TTL_SECONDS` | `3600` | Lifetime of per-session ownership tokens |
| `SSE_HEARTBEAT_SECONDS` | `15` | SSE keep-alive interval |
| `ENABLE_EXTRA_PASSIVE_CHECKS` | `true` | Extra passive checks listed above |
| `ENABLE_EPSS_KEV` | `false` | EPSS and CISA KEV enrichment (cached, offline-safe) |
| `ENABLE_DEEP_MODE` | `false` | AI planner and critic pass |
| `ENABLE_CYDX_VEX` | `true` | License and VEX data in the SBOM |
| `ENABLE_LOCAL_LLM` | `false` | Allow keyless local servers (Ollama, LM Studio) |

---

## API overview

Interactive docs are served by FastAPI at `/docs`. Scans are scoped to an anonymous `HttpOnly` `cph_session` cookie. On Vercel, stateless variants accept the scan result from the browser's `sessionStorage` instead.

| Area | Endpoints |
| --- | --- |
| **Health and status** | `GET /api/health`, `GET /api/status`, `POST /api/status/test-llm` |
| **Ownership** | `POST /api/ownership/token`, `POST /api/ownership/verify` |
| **Scanning** | `POST /api/scan/start`, `POST /api/scan/stream`, `GET /api/scan/{id}/stream`, `GET /api/scan/estimate-tokens` |
| **Results and history** | `GET /api/scans`, `GET /api/scans/{id}`, `DELETE /api/scans`, `GET`/`POST /api/scans/diff` |
| **Fix and verify** | `POST /api/scan/verify-fixes`, `POST /api/scan/{id}/rescan`, `POST /api/scan/{id}/findings/{fid}/toggle-fix` |
| **Exports** | `/api/scan/{id}/export/{json,markdown,sarif,sbom,pdf,patch}`, `/api/scan/{id}/badge.svg` |
| **Analyst chat** | `POST /api/guide/chat`, `POST /api/guide/chat/stream` |

Full reference: [`docs/API_ENDPOINTS.md`](docs/API_ENDPOINTS.md).

---

## Safety model

1. **Consent gate.** Every scan requires explicit confirmation of ownership or permission, enforced server-side and audit-logged (IP hashed, no source or secrets).
2. **Ownership verification** before any probing of sensitive paths. Prove control with one of:
   - a `<meta name="cyberpowerhouse-verify" content="TOKEN">` tag,
   - a file at `/.well-known/cyberpowerhouse-verify.txt` containing the token,
   - a DNS TXT record `cyberpowerhouse-verify=TOKEN` on the host.

   Tokens are per-session nonces with an expiry (a legacy deterministic token is still accepted).
3. **SSRF and DNS-rebinding defense.** Hostnames are resolved once, validated, and connected to by pinned IP with the original `Host` and TLS SNI preserved. Every redirect hop is re-validated. Private, loopback, link-local and metadata addresses are blocked. Downloads stream and abort at the size limit.
4. **Safe archives.** Zip-slip, symlink, zip-bomb, compression-ratio, file-count and extension checks on every upload.
5. **Prompt-injection isolation.** Scanned code and logs are passed to the AI inside `untrusted_data_only` delimiters, with credential patterns masked first.
6. **Signed results.** Reports and badges carry an HMAC signature so tampered payloads can be flagged.
7. **Rate limits** per IP and per target, plus per-scan and per-session token budgets.
8. **No offensive actions.** No exploitation payloads, no brute forcing, no use of discovered credentials.

The tool's own threat model is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Benchmark

Reproduce with:

```bash
python -m cli.benchmark --markdown
```

| Sample | Mode | Score | Grade | Findings (Crit/High/Med/Low/Info) |
| --- | --- | ---: | :---: | --- |
| `samples/vulnerable_app` | code | 16 | F | 33 (13/12/7/1/0) |
| `samples/vulnerable_site` | website | 39 | F | 21 (2/4/6/8/1) |
| `samples/clean_app` | code | 100 | A | 0 |

On these built-in samples the harness reports **54 true positives, 0 false positives and 0 false negatives**.

> **Read this honestly:** the samples were written for this project, so a perfect result shows the rules work as designed, not that the tool matches real-world performance. For an independent check, run it against OWASP Juice Shop, DVWA and NodeGoat using the steps in [`docs/BENCHMARK.md`](docs/BENCHMARK.md), and treat misses there as the real roadmap.

---

## Project structure

```text
app/
  main.py             FastAPI app, routes, session handling, security headers
  orchestrator.py     Parallel reviewers, SSE, synthesis, Deep Mode
  agents/             The six reviewers (+ shared BaseAgent)
  safety/             SSRF, ownership, upload, rate limit, consent, signing
  synthesis/          Dedupe, scoring, attack chains, threat model, enrichment
  reports/            Simple, expert, PDF, SARIF, SBOM, badge
  guide/              "Ask the analyst" assistant
  llm.py              Provider-agnostic LLM client, budgets, fallbacks, masking
cli/                  `scan` runner and benchmark harness
static/               Single-page SOC dashboard (HTML, CSS, JS)
samples/              Vulnerable app, vulnerable site, clean app
tests/                132 tests (unit, integration, per-rule true/false positive)
docs/                 Architecture, threat model, benchmark, API, token budget
```

---

## Testing and CI

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers safety controls (SSRF, zip-slip, signing, ownership), every detection rule with a true-positive and false-positive fixture, serverless mode, token budgets, and report exports.

GitHub Actions (`.github/workflows/ci.yml`) runs `ruff`, `bandit`, `pip-audit` and `pytest` on every push and pull request.

---

## Deployment

- **Docker / any host:** see [Quick start](#docker). `Procfile` is included for Procfile-based platforms.
- **Vercel (serverless):** `index.py` and `vercel.json` are included. Serverless mode switches on automatically when the `VERCEL` environment variable is set: temp data moves under `/tmp`, uploads are capped at 4 MB, follow-ups are stateless, and scans run in a single streaming request with a 270 s budget. Set `SIGNING_SECRET` as an environment variable, since in-memory state does not persist across instances.

---

## Limitations

- **Rule-based detection** catches known patterns. It does not replace a manual penetration test or a full SAST/DAST suite.
- **Website scans are passive and shallow:** public pages only, a small crawl (15 pages, depth 2), and no authenticated areas.
- **GitHub scans** analyze the current snapshot of public repositories, not git history.
- **Rate limits and history are per instance.** On serverless they are best-effort, and local scan history expires after `SCAN_HISTORY_TTL_HOURS`.
- **AI output can be wrong.** Findings and scores come from deterministic rules; explanations, summaries and chat answers come from a model, so review them before acting.

---

## Responsible use and license

Only scan systems you own or have **written permission** to test. You are responsible for how you use this tool.

Released under the **MIT License**. See [`LICENSE`](LICENSE).

If you find a security issue in Cyber PowerHouse itself, please open a private security advisory on the repository instead of a public issue.
