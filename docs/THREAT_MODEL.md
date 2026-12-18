# Cyber PowerHouse — Application Threat Model

This document analyzes security threats to **Cyber PowerHouse itself** as a web/API security scanner handling untrusted source code, archives, and third-party URLs.

---

## 1. Key Assets

| Asset | Confidentiality / Integrity Impact |
| --- | --- |
| Hosted / Local LLM API Keys (`LLM_API_KEY`, fallback keys) | Financial quota theft and third-party provider compromise |
| HMAC Report Signing Key (`SIGNING_SECRET`) | Forged scan grades, tamper-bypassed badges, or fake verification results |
| Ephemeral SQLite Database (`scans`, `llm_cache`, `notifications`) | Cross-session leakage of private customer findings and code snippets |
| Temporary Scan Workspaces (`tempfile` / `/tmp/cph_scans`) | Local disk exhaustion, path traversal, or residual source-code exposure |
| Server Host Network & Cloud Metadata | Internal service enumeration or cloud credential theft via SSRF |

---

## 2. Trust Boundaries

1. **Browser Client <-> FastAPI Backend:** Anonymous session boundary (`cph_session` `HttpOnly` cookie). All stateless `scan_result` JSON payloads from browsers are treated as untrusted until HMAC signature verification succeeds.
2. **Backend <-> Untrusted Scanned Targets (URLs, ZIPs, GitHub Repos):** Arbitrary attacker-controlled HTML, headers, filenames, dependencies, and AST nodes cross here.
3. **Backend <-> Outbound LLM Providers / Feeds (OSV.dev, EPSS, CISA KEV):** Extracted findings cross into prompts or enrichment queries.

---

## 3. Abuse Cases & Mitigations

| Threat / Abuse Case | Mitigation Implemented | Verification |
| --- | --- | --- |
| **SSRF / DNS Rebinding** into `127.0.0.1`, RFC1918, `169.254.169.254` | `validate_url_ssrf_with_ip()` resolves once, validates non-private IP, and pins IP into `PinnedIPTransport` (preserving `Host` + TLS SNI); every HTTP redirect hop is re-validated. | `test_dns_rebinding_prevented_by_pinned_ip`, `test_ssrf_blocks_restricted_targets` |
| **Zip-Slip / Symlink Traversal / Zip Bomb** on uploads | `extract_zip_safely()` rejects Windows/POSIX traversal segments (`..`, drive letters), symlinks, nested archives (`NESTED_ZIP_LIMIT`), uncompressed ratio >20x, and oversized streams. | `test_zip_slip_rejected`, `test_zip_slip_windows_and_nested_rejected`, `test_zip_bomb_compression_ratio_rejected` |
| **Oversized HTTP Response DoS** | `safe_fetch()` streams chunks via `client.stream()` and aborts immediately when bytes exceed `max_bytes`. | `test_safe_fetch_aborts_oversized_streaming_response` |
| **Prompt Injection via Scanned Source/Comments** | Prompts wrap code evidence inside `<UNTRUSTED_SCAN_DATA>` / `<SCAN_FINDINGS trust='untrusted_data_only'>`; system instructions explicitly forbid following data as commands. | `test_prompt_injection_inside_scanned_code_is_isolated` |
| **Secret Leakage in Logs / Reports / LLM Prompts** | `mask_secrets()` scrubs API keys before LLM prompts/storage; `_SafeLogFilter` scrubs structured app logs; `/api/status` & `/api/health` never emit API keys. | `test_status_never_contains_api_key_and_test_llm_works`, `test_a_and_b_scan_makes_at_most_2_calls_and_masks_prompts` |
| **Forged Stateless `ScanResult` Payloads** | `SIGNING_SECRET` HMAC-SHA256 signs every completed scan; stateless endpoints reject forged signatures (`HTTP 400`) and flag unsigned results as `signature_verified=False`. | `test_hmac_signing_rejects_forged_and_flags_unsigned` |
| **Rate-Limit Bypass via `X-Forwarded-For` Spoofing** | Local deployments ignore `X-Forwarded-For` (`request.client.host`); Vercel mode validates IP syntax strictly on the trusted client hop. | `test_xff_ignored_locally_and_validated_on_vercel` |
| **XSS in Console / Report UI** | Strict `Content-Security-Policy` (`script-src 'self'`), zero inline scripts/handlers, console log lines rendered solely via `textContent`. | `test_security_headers_present_on_app`, `test_scan_console_sse_events_and_xss_safety`, `test_phase3_frontend_csp_safety` |
| **Cross-Session History Exposure** | Session UUID stored in `HttpOnly`, `SameSite=Lax`, auto-`Secure` cookie scoping SQLite reads/deletes/diffs. | `test_session_scoping_and_clear_history` |
