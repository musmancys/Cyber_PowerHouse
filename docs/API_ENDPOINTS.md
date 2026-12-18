# CyberPowerHouse API Endpoints

All stateful scan and notification endpoints are scoped to the anonymous `cph_session` (`HttpOnly`, `SameSite=Lax`) cookie so visitors never see another session's scans. Stateless `POST` endpoints validate HMAC signatures on client-supplied `ScanResult` payloads.

## Health, Status & Ownership

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Deeper health probe (`db_ok`, `signing_enabled`, `ai_configured`, `version`, `serverless`, `max_upload_mb`) |
| `GET` | `/api/status` | App version, AI provider/model config, budgets, token usage, and Phase 3 feature flags (never exposes keys) |
| `POST` | `/api/status/test-llm` | Run a 5-token live AI connection check (`main`, `fallback`, or `second`) |
| `POST` | `/api/ownership/token` | Issue per-session expiring nonce verification token + legacy compatible token |
| `POST` | `/api/ownership/verify` | Verify domain ownership via meta tag, `.well-known`, or DNS TXT |

## Scanning, Patching & Diffs

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/scan/estimate-tokens` | Pre-scan estimated LLM calls and tokens for standard vs opt-in `deep_mode` |
| `POST` | `/api/scan/start` | Launch async 6-agent scan (`mode`, `consent`, optional `deep_mode`, URL/GitHub/file/paste/sample) |
| `POST` | `/api/scan/stream` | Execute entire scan inside a single SSE response (Vercel serverless mode, 270 s budget) |
| `GET` | `/api/scan/{id}/events` | SSE event stream with `Last-Event-ID` replay and periodic `heartbeat` events |
| `GET` | `/api/scans` | List session scans (`GET /api/history` alias preserved) |
| `GET` | `/api/scans/{id}` | Fetch a single session-owned scan report |
| `DELETE` | `/api/scans` | Clear session scans, notifications, and LLM cache |
| `DELETE` | `/api/scans/{id}` | Delete one scan from the session |
| `POST` | `/api/scans/{id}/rescan` | Re-score a saved scan after toggling fixed findings |
| `GET` | `/api/scans/diff` | Compare two session-owned scans (`baseline_id`, `current_id`) for new/fixed/regressed findings |
| `POST` | `/api/scans/diff` | Stateless scan diff for client-supplied `{baseline, current}` signed scans |
| `POST` | `/api/scan/verify-fixes` | Re-scan patched code or apply safe single-line `fix_diff` preview and compute before/after score deltas |

## Signed Exports & Analyst Chat

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/scan/{id}/export/{fmt}` | Signed download (`json`, `markdown`, `sarif`, `sbom`, `pdf`, `patch`) with `X-CyberPowerHouse-Signature` & `X-Scan-Verified` headers |
| `POST` | `/api/scan/export/{fmt}` | Stateless signed export (`json`, `markdown`, `sarif`, `sbom`, `pdf`, `patch`) |
| `GET` | `/api/scan/{id}/badge.svg` | Dynamic SVG security score badge (flags `(unverified)` if signature invalid) |
| `POST` | `/api/scan/badge.svg` | Stateless SVG score badge |
| `POST` | `/api/guide/chat` | Non-streaming Ask the Analyst (`en`/`ur`) |
| `POST` | `/api/guide/chat/stream` | Streaming SSE Ask the Analyst (`en`/`ur`) |
| `GET` | `/api/notifications` | List session notifications and unread count |
| `POST` | `/api/notifications/read` | Mark all session notifications as read |
