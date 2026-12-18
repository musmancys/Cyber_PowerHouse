"""Vulnerability enrichment (CVSS 3.1 vector, EPSS/CISA KEV, MITRE ATT&CK), scan diffing, and unified patching."""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Awaitable, Callable

import httpx

from app.config import get_settings
from app.models import Finding, ScanResult, Severity

_logger = logging.getLogger("cyberpowerhouse.enrichment")

_EPSS_CACHE: dict[str, tuple[float, float | None, float | None]] = {}
_KEV_CACHE: tuple[float, set[str]] = (0.0, set())
_CACHE_TTL_SECONDS = 3600.0

MITRE_CHAIN_TECHNIQUES: dict[str, list[str]] = {
    "CHAIN-SESSION-HIJACK": [
        "T1189 - Drive-by Compromise",
        "T1059.007 - JavaScript Execution",
        "T1539 - Steal Web Session Cookie",
    ],
    "CHAIN-SECRET-COMPROMISE": [
        "T1552.001 - Credentials In Files",
        "T1078.004 - Cloud Accounts",
    ],
    "CHAIN-INJECTION-RCE": [
        "T1190 - Exploit Public-Facing Application",
        "T1059 - Command and Scripting Interpreter",
        "AML.T0051 - LLM Prompt Injection",
    ],
    "CHAIN-INFRA-EXPOSURE": [
        "T1611 - Escape to Host",
        "T1530 - Data from Cloud Storage",
    ],
}


def compute_cvss_vector(
    severity: Severity,
    category: str = "General",
    cwe: str = "",
) -> str:
    """Compute a representative CVSS v3.1 vector string from severity, category, and CWE."""
    if severity == Severity.INFO:
        return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

    cat = (category or "").lower()
    cwe_str = (cwe or "").upper()
    ui = "R" if ("xss" in cat or "csrf" in cat or "client" in cat or "redirect" in cat or cwe_str in {"CWE-79", "CWE-352", "CWE-601"}) else "N"
    scope = "C" if (ui == "R" and cwe_str == "CWE-79") or "container" in cat or "infrastructure" in cat else "U"
    pr = "L" if ("auth" in cat or "ci/cd" in cat or "kubernetes" in cat) and severity in {Severity.MEDIUM, Severity.LOW} else "N"

    if severity == Severity.CRITICAL:
        return f"CVSS:3.1/AV:N/AC:L/PR:{pr}/UI:{ui}/S:{scope}/C:H/I:H/A:H"
    if severity == Severity.HIGH:
        ac = "H" if "transport" in cat else "L"
        return f"CVSS:3.1/AV:N/AC:{ac}/PR:{pr}/UI:{ui}/S:{scope}/C:H/I:L/A:N"
    if severity == Severity.MEDIUM:
        return f"CVSS:3.1/AV:N/AC:L/PR:{pr}/UI:{ui}/S:{scope}/C:L/I:L/A:N"
    return f"CVSS:3.1/AV:N/AC:H/PR:L/UI:{ui}/S:U/C:L/I:N/A:N"


def mitre_techniques_for_chain(chain_id: str) -> list[str]:
    """Return MITRE ATT&CK / ATLAS technique mappings for an attack chain."""
    return list(MITRE_CHAIN_TECHNIQUES.get(chain_id, ["T1190 - Exploit Public-Facing Application"]))


def extract_cve_ids(finding: Finding) -> list[str]:
    """Extract normalized CVE-YYYY-NNNN identifiers from finding fields."""
    text = f"{finding.cve} {finding.title} {finding.description}"
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text.upper())))


async def enrich_cve_findings(
    findings: list[Finding],
    *,
    force_network: bool | None = None,
    http_get: Callable[[str], Awaitable[Any]] | None = None,
) -> list[Finding]:
    """Populate CVSS 3.1 vector strings and optional cached EPSS/CISA KEV metadata."""
    global _KEV_CACHE
    settings = get_settings()
    allow_net = settings.enable_epss_kev if force_network is None else force_network

    cve_entries: list[tuple[Finding, list[str]]] = []
    all_cves: set[str] = set()
    for f in findings:
        if not f.cvss_vector:
            f.cvss_vector = compute_cvss_vector(f.severity, f.category, f.cwe)
        cves = extract_cve_ids(f)
        if cves:
            cve_entries.append((f, cves))
            all_cves.update(cves)

    if not all_cves:
        return findings

    now = time.monotonic()

    # Populate from warm caches first even when offline
    if allow_net:
        # 1. CISA KEV catalog (cached in-process with TTL)
        kev_ts, kev_set = _KEV_CACHE
        if not kev_set or (now - kev_ts) > _CACHE_TTL_SECONDS:
            try:
                if http_get is not None:
                    kev_data = await http_get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
                else:
                    async with httpx.AsyncClient(timeout=httpx.Timeout(4.0)) as client:
                        resp = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
                        kev_data = resp.json() if resp.status_code == 200 else {}
                if isinstance(kev_data, dict):
                    vulns = kev_data.get("vulnerabilities") or []
                    kev_set = {str(v.get("cveID", "")).upper() for v in vulns if v.get("cveID")}
                    _KEV_CACHE = (now, kev_set)
            except Exception as exc:
                _logger.debug("CISA KEV enrichment skipped (offline/rate-limited): %s", type(exc).__name__)

        # 2. EPSS scores for uncached CVEs
        uncached = [
            c for c in sorted(all_cves)
            if c not in _EPSS_CACHE or (now - _EPSS_CACHE[c][0]) > _CACHE_TTL_SECONDS
        ]
        if uncached:
            try:
                query = ",".join(uncached[:30])
                url = f"https://api.first.org/data/v1/epss?cve={query}"
                if http_get is not None:
                    epss_data = await http_get(url)
                else:
                    async with httpx.AsyncClient(timeout=httpx.Timeout(4.0)) as client:
                        resp = await client.get(url)
                        epss_data = resp.json() if resp.status_code == 200 else {}
                if isinstance(epss_data, dict):
                    for item in epss_data.get("data") or []:
                        cid = str(item.get("cve", "")).upper()
                        if cid:
                            score = float(item.get("epss", 0.0))
                            pct = float(item.get("percentile", 0.0))
                            _EPSS_CACHE[cid] = (now, score, pct)
            except Exception as exc:
                _logger.debug("EPSS enrichment skipped (offline/rate-limited): %s", type(exc).__name__)

    kev_set = _KEV_CACHE[1]
    for f, cves in cve_entries:
        best_epss: float | None = None
        best_pct: float | None = None
        is_kev = False
        for cid in cves:
            if cid in kev_set:
                is_kev = True
            cached_entry = _EPSS_CACHE.get(cid)
            if cached_entry and cached_entry[1] is not None:
                if best_epss is None or cached_entry[1] > best_epss:
                    best_epss = round(cached_entry[1], 4)
                    best_pct = round(cached_entry[2] or 0.0, 4)
        f.epss_score = best_epss
        f.epss_percentile = best_pct
        if is_kev:
            f.cisa_kev = True

    return findings


def _finding_fingerprint(f: Finding) -> tuple[str, str, str]:
    loc = re.sub(r":\d+$", "", (f.location or "").strip().lower())
    return (f.title.strip().lower(), (f.category or "").strip().lower(), loc)


def diff_scans(baseline: ScanResult, current: ScanResult) -> dict[str, Any]:
    """Compare two ScanResult objects and classify new, fixed, regressed, and unchanged findings."""
    base_map: dict[tuple[str, str, str], Finding] = {}
    for f in baseline.findings:
        fp = _finding_fingerprint(f)
        if fp not in base_map:
            base_map[fp] = f

    curr_map: dict[tuple[str, str, str], Finding] = {}
    for f in current.findings:
        fp = _finding_fingerprint(f)
        if fp not in curr_map:
            curr_map[fp] = f

    new_findings: list[dict[str, Any]] = []
    fixed_findings: list[dict[str, Any]] = []
    regressed_findings: list[dict[str, Any]] = []
    unchanged_count = 0

    sev_rank = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }

    for fp, cf in curr_map.items():
        bf = base_map.get(fp)
        entry = {
            "id": cf.id,
            "title": cf.title,
            "severity": cf.severity.value,
            "category": cf.category,
            "location": cf.location,
        }
        if bf is None:
            if not cf.fixed:
                new_findings.append(entry)
        elif (bf.fixed and not cf.fixed) or (not cf.fixed and sev_rank[cf.severity] > sev_rank[bf.severity]):
            regressed_findings.append(entry)
        elif not bf.fixed and cf.fixed:
            fixed_findings.append(entry)
        else:
            unchanged_count += 1

    for fp, bf in base_map.items():
        if fp not in curr_map and not bf.fixed:
            fixed_findings.append(
                {
                    "id": bf.id,
                    "title": bf.title,
                    "severity": bf.severity.value,
                    "category": bf.category,
                    "location": bf.location,
                }
            )

    return {
        "baseline_scan_id": baseline.scan_id,
        "current_scan_id": current.scan_id,
        "baseline_target": baseline.target_label,
        "current_target": current.target_label,
        "score_before": baseline.score,
        "score_after": current.score,
        "score_delta": current.score - baseline.score,
        "grade_before": baseline.grade,
        "grade_after": current.grade,
        "new": new_findings,
        "fixed": fixed_findings,
        "regressed": regressed_findings,
        "unchanged_count": unchanged_count,
    }


def build_unified_patch(scan_result: ScanResult) -> str:
    """Bundle all finding fix_diffs into a single reviewable .patch document."""
    lines = [
        f"# CyberPowerHouse Unified Remediation Patch — {scan_result.target_label} ({scan_result.scan_id})",
        f"# Baseline Score: {scan_result.score}/100 ({scan_result.grade})",
        "",
    ]
    count = 0
    for f in scan_result.findings:
        if f.fixed or not (f.fix_diff or "").strip():
            continue
        count += 1
        rel_path = (f.location or "file").split(":")[0].strip() or "file"
        lines.append(f"# [{f.id}] {f.severity.value} — {f.title} ({f.location})")
        lines.append(f"--- a/{rel_path}")
        lines.append(f"+++ b/{rel_path}")
        diff_body = f.fix_diff.strip("\n")
        if "@@" not in diff_body:
            lines.append("@@ -1,1 +1,1 @@")
        lines.append(diff_body)
        lines.append("")
    if count == 0:
        lines.append("# No code patch diffs available in this scan (e.g., website-only or clean scan).")
    return "\n".join(lines).rstrip() + "\n"
