# Changelog

## v1.6.0
### Security Hardening, Quality Proof, Passive Rules, Remediation Loop & Docs
- **Phase 1 — Stability & Tool Security:** Added DNS-pinned `PinnedIPTransport` (anti-DNS-rebinding while keeping `Host` & TLS SNI) and streaming early-abort `max_bytes` checks in `safe_fetch()`; added expiring per-session nonce ownership verification alongside legacy tokens; added HMAC-SHA256 signing (`SIGNING_SECRET`) on completed scans/exports/badges with verification on stateless endpoints; extracted `RateLimiterBackend` interface and restricted `X-Forwarded-For` trust to validated Vercel serverless hops; enabled SQLite WAL mode + `busy_timeout=5000`, structured request IDs + secret-scrubbed logs, global JSON exception handler, SSE heartbeats, guaranteed temp-dir cleanup, deeper `/api/health`, and corrected v1.4.0 scoring formula documentation.
- **Phase 2 — Quality & Proof:** Added `samples/clean_app`, reproducible benchmark harness (`cli/benchmark.py`) and `docs/BENCHMARK.md` (with Juice Shop / DVWA / NodeGoat instructions), CI workflow (`.github/workflows/ci.yml` running `pytest`, `ruff`, `bandit`, `pip-audit`), non-root `Dockerfile` `HEALTHCHECK`, and expanded tests to 132 total cases covering rule TP/FP pairs, SSRF/rebinding, zip-slip, HMAC tampering, and prompt-injection isolation.
- **Phase 3 — New Capabilities (behind safe config flags):**
  - Vulnerability enrichment: CVSS v3.1 vectors on all findings, optional cached EPSS + CISA KEV lookup (`ENABLE_EPSS_KEV=false`) prioritized in Fix Roadmap, and MITRE ATT&CK / ATLAS techniques on attack chains.
  - Extra passive checks (`ENABLE_EXTRA_PASSIVE_CHECKS=true`): arbitrary CORS `Origin` reflection, open redirect links/forms, GitHub Actions hygiene (`write-all`, unpinned actions, echoed secrets), Kubernetes manifests (`hostPath`, `runAsUser: 0`, missing limits), CAA & DKIM DNS checks, dependency typosquatting heuristics, allowlist-filtered high-entropy secrets, and OWASP LLM Top 10 code indicators.
  - Fix & Verify loop: unified `.patch` export (`GET/POST /api/scan/.../export/patch`) and `POST /api/scan/verify-fixes` re-scan delta UI.
  - Scan history & trends: `GET/POST /api/scans/diff` (new/fixed/regressed) and Score Trend Over Time canvas chart on Reports.
  - CycloneDX 1.5 SBOM with SPDX licenses and VEX `vulnerabilities` links (`ENABLE_CYDX_VEX=true`).
  - Opt-in Deep Mode (`ENABLE_DEEP_MODE=false` / `deep_mode` form toggle) with AI planner & High/Critical critic pass plus `/api/scan/estimate-tokens`.
  - Local OpenAI-compatible LLM support (`ollama`, `lmstudio`) via `LLM_BASE_URL` / `ENABLE_LOCAL_LLM`.
  - Reports Urdu summary extension (`urdu_summary`) and Executive / Developer / Auditor role view toggle.
- **Phase 4 — Docs & Presentation:** Added `README.md`, `docs/THREAT_MODEL.md`, updated `docs/architecture.md` and `docs/API_ENDPOINTS.md`.

## v1.5.0
### Vercel Serverless Mode
- Added automatic **serverless mode** activated by the `VERCEL` environment variable while keeping local (`python run.py`, Docker) behavior unchanged.
- Moved SQLite and temp scan directories under `/tmp` (created lazily, never writing under `BASE_DIR`) and lowered `MAX_UPLOAD_MB` to `4` in serverless mode with UI label updates and friendly errors.
- Added `POST /api/scan/stream` to run scans inside a single streaming SSE request with a 270 s time budget and a final `result` event, plus `"serverless"` in `GET /api/health`.
- Added `sessionStorage`-backed stateless follow-ups (`POST /api/scan/rescan`, `POST /api/scan/retry-ai`, `POST /api/scan/findings/{finding_id}/toggle-fix`, `POST /api/guide/chat` / `stream` with `scan_result`, and `POST /api/scan/export/*` + `POST /api/scan/badge.svg`) with 1 MB body caps, Pydantic validation, and secret re-masking.
- Served the built-in sample website in-process at `/demo-site/` and scanned it via `httpx.ASGITransport` with zero network calls and no relaxation of SSRF rules for real URLs.
- Added `get_client_ip(request)` (`X-Forwarded-For` on Vercel, `request.client.host` locally), `<= 8s` live AI key validation timeout, `index.py`, `vercel.json`, `requirements-dev.txt`, and `tests/test_serverless.py`.

## v1.4.0
### Diminishing-Returns Grading, Fallback Models & Scan Console
- Replaced linear saturating scoring with deterministic diminishing-returns scoring (`100 - 88 * (1 - exp(-wsum^0.68 / 22))`) and added `grade_breakdown` on Results.
- Added `LLM_FALLBACK_MODEL` (same provider) and optional second-provider fallback (`LLM_FALLBACK_PROVIDER`, `LLM_FALLBACK_API_KEY`, `LLM_FALLBACK_BASE_URL`, `LLM_FALLBACK_MODEL_NAME`); 400/401/403 fail immediately without fallback; Settings shows per-tier Test connection buttons.
- Added the dark `#05080F` **Scan console** panel on Live scan, collapsed live bar on Overview, and saved console log on Results, backed by real `Last-Event-ID` SSE events rendered with `textContent` only.

## v1.3.0
### Security Dashboard Shell, Session Isolation & New Backend Endpoints
- Replaced the frontend shell with a dark-default security dashboard (left sidebar, top bar with target selector, mode badge, theme toggle, notifications bell, and `+ New scan` button; collapsible on tablet, slide-over on 360px mobile) plus a separately designed light theme.
- Added the **Start a new assessment** modal (`Website | GitHub | Upload | Paste code`) with inline validation, Esc/X focus restoration, and sample buttons.
- Added session-scoped backend endpoints (`/api/scans`, `/api/scans/{id}`, `DELETE /api/scans`, `/api/scans/{id}/rescan`, `/api/status`, `/api/status/test-llm`, `/api/notifications`, `/api/notifications/read`) using an anonymous `HttpOnly`, `SameSite=Lax` cookie (`cph_session`).
- Added **Reports**, **Settings** (Appearance, AI Connection Test, AI Usage, Clear Scan History, Voice), **Notifications** popover, **Security & ethics** page, and **Help (?)** shortcuts drawer (`/` chat, `N` new scan, `G then R` reports).

## v1.2.0
### Token Efficiency & Free-Tier Provider Support (>90% Scan Token Reduction)
- Added token usage metering (`app/llm.py`) and before/after measurements in `docs/TOKEN_BUDGET.md`.
- Capped scan-time AI usage to at most 2 calls (fast-model triage for low-confidence findings only + single strict-JSON synthesis over clustered compact indices).
- Moved per-finding explanations, diffs, PR descriptions, and Urdu translations to on-demand generation with ephemeral SQLite caching (`llm_cache`) and Anthropic/Gemini prompt caching.
- Added retrieval-based context (compact index + at most 3 matched findings) and >6-turn history summarization to **Ask the analyst**.
- Added `LLM_MODEL_FAST`, `LLM_BASE_URL` (for Groq/OpenRouter), global concurrency limit (`LLM_MAX_CONCURRENCY=2`), exponential backoff on 429/5xx, 5-token startup key validation, and per-scan/per-session token budgets with a quiet UI usage counter.

## v1.1.0
### A. Removed Demo Mode
- Deleted `DEMO_MODE` config, template-based fake AI explanations, the `"Demo mode"` badge, and demo-mode tests/docs.
- Enforced `LLM_PROVIDER`, `LLM_API_KEY`, and `LLM_MODEL` validation on startup and before scans/chats; added a setup screen when missing or invalid.
- Added explicit AI failure notices (`"The AI explanation failed: <reason>. Retry"`) with a **Retry** button while preserving real scanner findings.
- Renamed sample buttons to **Try a sample project** and **Try the sample website**.

### B. Promoted "Ask the analyst" Chat
- Renamed chat to **Ask the analyst** across the UI.
- Added a persistent 360px right-side panel on Scan, Live scan, and Results (open by default on Results) and a mobile bottom bar/sheet.
- Added header **Ask the analyst (/)** button, `/` keyboard shortcut, context-aware suggested chips, and **Ask about this** buttons on every finding with a removable context chip.
- Added SSE token streaming (`/api/guide/chat/stream`), safe markdown rendering with Copy buttons, **Stop** button, English/Urdu toggle, voice input (feature-detected), and a live landing-page chat preview.

### C. Human-Made Light-First Redesign
- Wrote and self-critiqued `docs/design-plan.md` before implementation.
- Switched default theme to archival paper-white (`#F7F7F5`), ink-navy (`#141B29`), hairline borders (`#DDE1E6`), deep teal accent (`#0F6B63`), and muted severity colors, plus a separately crafted dark theme.
- Paired `Source Serif 4` headings/prose with `Public Sans` UI and `JetBrains Mono` strictly inside code blocks.
- Replaced card walls with document-style severity-grouped finding rows, human-job reviewer names, and a calm Live scan view.
