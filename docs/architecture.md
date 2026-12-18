# CyberPowerHouse Architecture

CyberPowerHouse uses a deterministic, error-isolated 6-agent pipeline orchestrated by FastAPI and streamed to the browser via Server-Sent Events (SSE) with periodic heartbeats and SQLite WAL persistence (or stateless `sessionStorage` on Vercel).

```mermaid
flowchart TB
  UI["Hybrid SOC Web UI / CLI"] -->|"Consent + Target"| Safety["Safety Layer: Pinned-IP SSRF, Nonce Ownership, Upload, RateLimit, Consent"]
  Safety --> Orch["Async Orchestrator + SSE Heartbeat"]
  Orch -->|"Opt-in Deep Mode"| Plan["AI Planner Step"]
  Orch --> A1["1. ReconMapper (Crawl, JS, Open Redirect)"]
  A1 --> A2["2. TransportAndCookieAnalyst (TLS, Headers, CORS Origin Probe, Cookies)"]
  A1 --> A3["3. CodeInspector (AST, Multi-Lang, OWASP LLM Top 10)"]
  A1 --> A4["4. SecretsAndSupplyChain (Secrets, Entropy, Typosquat, OSV, CycloneDX VEX)"]
  A1 --> A5["5. InfraAndThreatHunter (Docker, K8s, GHA, TF, OpenAPI, CAA/DKIM, YARA)"]
  A1 --> A6["6. AuthPrivacyCompliance (Auth, PII Logging, GDPR)"]
  A2 & A3 & A4 & A5 & A6 --> Enrich["Dedupe + CVSS 3.1 + Optional EPSS/KEV + MITRE Chains"]
  Enrich -->|"Opt-in Deep Mode"| Critic["High/Critical Critic Pass"]
  Enrich & Critic --> Synth["Lead Analyst Synthesizer + HMAC Signer"]
  Synth --> Reports["Simple (EN/UR + Role Views), Expert, PDF, SARIF, SBOM/VEX, .patch, Badge"]
  Synth --> Verify["Fix & Verify Re-Scan Loop + Scan Diff"]
  Synth --> Guide["Ask the Analyst Chat (EN/UR)"]
```
