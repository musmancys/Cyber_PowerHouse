"""Phase 3 tests: enrichment, new passive rules (TP/FP), patch/verify, diff, VEX SBOM, deep mode, local LLM, role views."""
from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.code_inspector import CodeInspectorAgent
from app.agents.infra_threat import InfraAndThreatHunterAgent
from app.agents.recon_mapper import ReconMapperAgent
from app.agents.secrets_supply_chain import SecretsAndSupplyChainAgent
from app.agents.transport_cookie import TransportAndCookieAnalystAgent
from app.config import Settings, get_settings
from app.db import save_scan_result
from app.llm import LLMClient
from app.main import app
from app.models import Finding, ScanMode, ScanResult, ScanTarget, Severity
from app.orchestrator import estimate_scan_token_usage, execute_scan
from app.reports.simple import build_simple_report
from app.safety.signing import sign_scan_result
from app.synthesis.business_impact import estimate_business_impact
from app.synthesis.chains import build_attack_chains
from app.synthesis.enrichment import build_unified_patch, diff_scans, enrich_cve_findings
from app.synthesis.scoring import build_roadmap


async def _run_agent_on_files(agent, files: dict[str, str], root: Path):
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return await agent.run(ScanTarget(mode=ScanMode.CODE, code_dir=str(root), target_label="p3_test"))


@pytest.mark.asyncio
async def test_epss_kev_enrichment_and_offline_fallback(monkeypatch):
    f_kev = Finding(
        id="F1",
        agent="Secrets",
        title="Vuln CVE-2020-14343",
        severity=Severity.HIGH,
        cve="CVE-2020-14343",
        location="requirements.txt",
        description="PyYAML RCE",
        impact="RCE",
        remediation="Upgrade",
        category="Supply Chain",
    )
    f_plain = Finding(
        id="F2",
        agent="Code",
        title="Crit Local Issue",
        severity=Severity.CRITICAL,
        location="app.py:1",
        description="Local crit",
        impact="High",
        remediation="Fix",
        category="Code Security",
    )

    async def fake_http_get(url: str):
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2020-14343"}]}
        if "epss" in url:
            return {"data": [{"cve": "CVE-2020-14343", "epss": "0.8421", "percentile": "0.9912"}]}
        return {}

    await enrich_cve_findings([f_kev, f_plain], force_network=True, http_get=fake_http_get)
    assert f_kev.cisa_kev is True
    assert f_kev.epss_score == pytest.approx(0.8421, abs=1e-4)
    assert f_kev.cvss_vector.startswith("CVSS:3.1/")
    assert f_plain.cvss_vector.startswith("CVSS:3.1/")

    roadmap = build_roadmap([f_plain, f_kev])
    assert roadmap[0].finding_id == "F1"  # CISA KEV prioritized first in Fix Now

    # Graceful offline fallback must never crash
    async def offline_get(url: str):
        raise httpx.ConnectError("offline")

    f_new = Finding(
        id="F3",
        agent="Secrets",
        title="Vuln CVE-2099-0001",
        severity=Severity.MEDIUM,
        cve="CVE-2099-0001",
        location="requirements.txt",
        description="Offline test",
        impact="Med",
        remediation="Upgrade",
        category="Supply Chain",
    )
    res = await enrich_cve_findings([f_new], force_network=True, http_get=offline_get)
    assert res[0].cvss_vector.startswith("CVSS:3.1/")
    assert res[0].cisa_kev is False


def test_mitre_attack_chain_mapping():
    findings = [
        Finding(
            id="S1",
            agent="Secrets",
            title="Hardcoded API Key",
            severity=Severity.CRITICAL,
            location="cfg.py:1",
            description="Key",
            impact="Takeover",
            remediation="Env var",
            category="Secrets",
        )
    ]
    chains = build_attack_chains(findings)
    assert chains
    assert chains[0].mitre_techniques
    assert any(t.startswith("T") for t in chains[0].mitre_techniques)


@pytest.mark.asyncio
async def test_extra_passive_cors_origin_reflection_tp_and_fp(monkeypatch):
    agent = TransportAndCookieAnalystAgent()

    async def fake_fetch_tp(url, **kwargs):
        hdrs = kwargs.get("headers") or {}
        req = httpx.Request("GET", url)
        if hdrs.get("Origin") == "https://untrusted-origin.example":
            return httpx.Response(
                200,
                request=req,
                headers={"access-control-allow-origin": "https://untrusted-origin.example", "access-control-allow-credentials": "true"},
                text="ok",
            ), [url]
        return httpx.Response(200, request=req, headers={"strict-transport-security": "max-age=31536000"}, text="ok"), [url]

    monkeypatch.setattr("app.agents.transport_cookie.safe_fetch", fake_fetch_tp)
    tp = await agent.run(ScanTarget(mode=ScanMode.WEBSITE, target_url="https://example.com/", is_sample=False))
    assert any("Arbitrary Origin Reflection" in f.title for f in tp)

    async def fake_fetch_fp(url, **kwargs):
        req = httpx.Request("GET", url)
        return httpx.Response(200, request=req, headers={"access-control-allow-origin": "https://app.example.com"}, text="ok"), [url]

    monkeypatch.setattr("app.agents.transport_cookie.safe_fetch", fake_fetch_fp)
    fp = await agent.run(ScanTarget(mode=ScanMode.WEBSITE, target_url="https://example.com/", is_sample=False))
    assert not any("Arbitrary Origin Reflection" in f.title for f in fp)


@pytest.mark.asyncio
async def test_extra_passive_open_redirect_tp_and_fp(monkeypatch):
    agent = ReconMapperAgent()

    async def fake_fetch_tp(url, **kwargs):
        req = httpx.Request("GET", url)
        if url.endswith(("robots.txt", "security.txt")):
            return httpx.Response(404, request=req, text=""), [url]
        html = '<a href="/login?next=https://evil.example/phish">Login</a>'
        return httpx.Response(200, request=req, text=html), [url]

    monkeypatch.setattr("app.agents.recon_mapper.safe_fetch", fake_fetch_tp)
    tp = await agent.run(ScanTarget(mode=ScanMode.WEBSITE, target_url="https://example.com/", is_sample=True))
    assert any("Open Redirect" in f.title for f in tp)

    async def fake_fetch_fp(url, **kwargs):
        req = httpx.Request("GET", url)
        if url.endswith(("robots.txt", "security.txt")):
            return httpx.Response(404, request=req, text=""), [url]
        html = '<a href="/login?next=/dashboard">Login</a>'
        return httpx.Response(200, request=req, text=html), [url]

    monkeypatch.setattr("app.agents.recon_mapper.safe_fetch", fake_fetch_fp)
    fp = await agent.run(ScanTarget(mode=ScanMode.WEBSITE, target_url="https://example.com/", is_sample=True))
    assert not any("Open Redirect" in f.title for f in fp)


@pytest.mark.asyncio
async def test_extra_passive_gha_and_k8s_tp_and_fp(tmp_path):
    agent = InfraAndThreatHunterAgent()
    tp_files = {
        ".github/workflows/ci.yml": "permissions: write-all\nsteps:\n  - uses: actions/checkout@v4\n  - run: echo ${{ secrets.DEPLOY_KEY }}\n",
        "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsUser: 0\n      volumes:\n        - name: host\n          hostPath:\n            path: /var/run\n",
    }
    fp_files = {
        ".github/workflows/ci.yml": "permissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
        "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 10001\n      containers:\n        - name: app\n          resources:\n            limits:\n              cpu: '200m'\n",
    }
    tp = await _run_agent_on_files(agent, tp_files, tmp_path / "infra_tp")
    tp_titles = " | ".join(f.title for f in tp)
    for expected in ["write-all", "Unpinned Third-Party Action", "Echoes Secret", "hostPath", "Runs as Root User", "Missing Resource Limits"]:
        assert expected in tp_titles

    fp = await _run_agent_on_files(agent, fp_files, tmp_path / "infra_fp")
    assert fp == []


@pytest.mark.asyncio
async def test_extra_passive_dns_caa_dkim_tp_and_fp(monkeypatch):
    agent = InfraAndThreatHunterAgent()

    def resolve_tp(name, rdtype, lifetime=3.0):
        if rdtype == "TXT" and not name.startswith("_dmarc.") and "_domainkey" not in name:
            return ["v=spf1 -all"]
        if rdtype == "TXT" and name.startswith("_dmarc."):
            return ["v=DMARC1; p=reject;"]
        raise ValueError("NXDOMAIN")

    monkeypatch.setattr("app.agents.infra_threat.dns.resolver.resolve", resolve_tp)
    tp = await agent.run(ScanTarget(mode=ScanMode.WEBSITE, target_url="https://example.org/", is_sample=False))
    tp_titles = " | ".join(f.title for f in tp)
    assert "CAA" in tp_titles
    assert "DKIM" in tp_titles

    def resolve_fp(name, rdtype, lifetime=3.0):
        if rdtype == "CAA":
            return ['0 issue "letsencrypt.org"']
        if "_domainkey" in name:
            return ["v=DKIM1; k=rsa; p=MIIBIjAN"]
        if name.startswith("_dmarc."):
            return ["v=DMARC1; p=reject;"]
        return ["v=spf1 -all"]

    monkeypatch.setattr("app.agents.infra_threat.dns.resolver.resolve", resolve_fp)
    fp = await agent.run(ScanTarget(mode=ScanMode.WEBSITE, target_url="https://example.org/", is_sample=False))
    assert not any("CAA" in f.title or "DKIM" in f.title for f in fp)


@pytest.mark.asyncio
async def test_extra_passive_typosquat_high_entropy_and_llm_top10_tp_and_fp(tmp_path):
    sec_agent = SecretsAndSupplyChainAgent()
    with patch.object(SecretsAndSupplyChainAgent, "_query_osv_batch", return_value={}):
        tp_sec = await _run_agent_on_files(
            sec_agent,
            {
                "requirements.txt": "reqeusts==2.31.0\n",
                "tokens.py": 'CUSTOM_CRED = "Zx9Kq2Lm8Np4Rt7Vw1Xy6Ab3Cd5Ef0Gh9Jk"\n',
            },
            tmp_path / "sec_tp",
        )
        fp_sec = await _run_agent_on_files(
            sec_agent,
            {
                "requirements.txt": "requests==2.32.3\n",
                "tokens.py": 'DOCS_URL = "https://example.com/some/very/long/path/reference/AbCdEfGhIjKl"\nHASH_REF = "sha384-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890+/="\n',
            },
            tmp_path / "sec_fp",
        )
    sec_titles = " | ".join(f.title for f in tp_sec)
    assert "Typosquatting" in sec_titles
    assert "High-Entropy" in sec_titles
    assert fp_sec == []

    code_agent = CodeInspectorAgent()
    tp_llm = await _run_agent_on_files(
        code_agent,
        {
            "ai.py": (
                "from openai import OpenAI\n"
                "client = OpenAI(api_key='literal_hardcoded_secret_value_123456')\n"
                "tool = PythonREPLTool(allow_dangerous_code=True)\n"
                "cursor.execute(llm_response)\n"
            )
        },
        tmp_path / "llm_tp",
    )
    fp_llm = await _run_agent_on_files(
        code_agent,
        {
            "ai.py": (
                "import os, json\n"
                "from openai import OpenAI\n"
                "client = OpenAI(api_key=os.getenv('OPENAI_API_KEY'))\n"
                "parsed = json.loads(llm_response)\n"
            )
        },
        tmp_path / "llm_fp",
    )
    llm_titles = " | ".join(f.title for f in tp_llm)
    assert "OWASP LLM02" in llm_titles
    assert "OWASP LLM06" in llm_titles
    assert "OWASP LLM07" in llm_titles
    assert fp_llm == []


@pytest.mark.asyncio
async def test_cydx_sbom_licenses_and_vex(tmp_path):
    agent = SecretsAndSupplyChainAgent()
    with patch.object(SecretsAndSupplyChainAgent, "_query_osv_batch", return_value={}):
        t = ScanTarget(mode=ScanMode.CODE, code_dir=str(tmp_path / "vex"), target_label="vex")
        Path(t.code_dir).mkdir(parents=True, exist_ok=True)
        (Path(t.code_dir) / "requirements.txt").write_text("pyyaml==5.1\n", encoding="utf-8")
        await agent.run(t)
    assert t.sbom["components"][0]["licenses"][0]["license"]["id"] == "MIT"
    assert t.sbom["vulnerabilities"][0]["id"] == "CVE-2020-14343"
    assert t.sbom["vulnerabilities"][0]["analysis"]["state"] == "exploitable"


def test_patch_export_verify_fixes_diff_and_role_views():
    client = TestClient(app)

    # Scan pasted vulnerable code, export patch, and verify fixes cleanly
    bad_code = "import pickle\ndef load_it(raw):\n    return pickle.loads(raw)\n"
    f = Finding(
        id="COD-1",
        agent="CodeInspector",
        title="Insecure Deserialization (pickle.loads)",
        severity=Severity.CRITICAL,
        location="app.py:3",
        description="Pickle RCE",
        impact="RCE",
        remediation="Use json.loads()",
        fix_diff="- return pickle.loads(raw)\n+ return json.loads(raw)",
        category="Code Security",
    )
    scan_before = sign_scan_result(
        ScanResult(
            scan_id="cph_patch_test",
            mode=ScanMode.CODE,
            target_label="app.py",
            score=45,
            grade="F",
            findings=[f],
            simple_report=build_simple_report(
                score=45,
                grade="F",
                findings=[f],
                business_impact=estimate_business_impact([f], 45),
            ),
        )
    )
    assert scan_before.simple_report["urdu_summary"]
    assert set(scan_before.simple_report["role_views"].keys()) == {"executive", "developer", "auditor"}

    patch_text = build_unified_patch(scan_before)
    assert "--- a/app.py" in patch_text
    assert "+ return json.loads(raw)" in patch_text

    r_patch = client.post("/api/scan/export/patch", json=scan_before.model_dump(mode="json"))
    assert r_patch.status_code == 200
    assert "+ return json.loads(raw)" in r_patch.text

    # Fix & verify loop using patched code vs baseline
    r_verify = client.post(
        "/api/scan/verify-fixes",
        data={
            "baseline_result_json": scan_before.model_dump_json(),
            "pasted_code": bad_code,
            "pasted_filename": "app.py",
            "apply_suggested_fixes": "true",
        },
    )
    assert r_verify.status_code == 200
    v_data = r_verify.json()
    assert v_data["before_score"] == 45
    assert v_data["after_score"] > v_data["before_score"]
    assert v_data["resolved_count"] >= 1

    # Scan diff API
    after_res = ScanResult.model_validate(v_data["after_scan_result"])
    d = diff_scans(scan_before, after_res)
    assert d["score_delta"] > 0
    assert len(d["fixed"]) == 1

    r_diff = client.post(
        "/api/scans/diff",
        json={"baseline": scan_before.model_dump(mode="json"), "current": v_data["after_scan_result"]},
    )
    assert r_diff.status_code == 200
    assert r_diff.json()["score_delta"] > 0


@pytest.mark.asyncio
async def test_deep_mode_and_local_llm_support(monkeypatch):
    # Pre-scan token estimate reflects standard vs deep mode
    est_std = estimate_scan_token_usage("code", deep_mode=False)
    est_deep = estimate_scan_token_usage("code", deep_mode=True)
    assert est_deep["estimated_tokens"] >= est_std["estimated_tokens"]

    # Local LLM validation allows ollama + base URL without external API key
    local_settings = Settings()
    local_settings.llm_provider = "ollama"
    local_settings.llm_model = "llama3.2"
    local_settings.llm_api_key = ""
    local_settings.llm_base_url = "http://localhost:11434/v1"
    local_settings.enable_local_llm = True
    ok, err = local_settings.validate_llm_config()
    assert ok is True, err
    client = LLMClient()
    client.settings = local_settings
    chain = client._build_target_chain()
    assert chain[0].provider == "ollama"
    assert chain[0].base_url == "http://localhost:11434/v1"

    # Deep mode scan populates planner_notes & critic_notes without breaking findings
    from app.config import SAMPLES_DIR

    res = await execute_scan(
        ScanTarget(
            mode=ScanMode.CODE,
            code_dir=str(SAMPLES_DIR / "vulnerable_app"),
            verified_owner=True,
            is_sample=True,
            target_label="vulnerable_app",
        ),
        scan_id="cph_deep_1",
        cleanup_temp=False,
        skip_ai_summary=True,
        persist=False,
        deep_mode=True,
    )
    assert res.deep_mode is True
    assert any("Deep Mode Planner" in ln for ln in res.planner_notes)
    assert any("Critic verified" in ln for ln in res.critic_notes)
    assert len(res.findings) == 33


def test_phase3_frontend_csp_safety():
    html = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")
    assert 'data-export="patch"' in html
    assert 'id="res-verify-fixes-btn"' in html
    assert 'id="rep-trend-chart"' in html
    assert 'id="ns-deep-mode"' in html
    assert 'data-role-view="auditor"' in html
    # Zero inline event handlers
    assert not re.search(r"\son[a-z]+\s*=", html, re.I)
