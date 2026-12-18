"""Application configuration loaded strictly from environment variables."""
from __future__ import annotations

import os
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

load_dotenv(override=True)

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLES_DIR = BASE_DIR / "samples"
STATIC_DIR = BASE_DIR / "static"

SUPPORTED_LLM_PROVIDERS = {"anthropic", "openai", "gemini", "ollama", "lmstudio"}


def is_serverless_env() -> bool:
    """Return True when running in Vercel serverless mode (VERCEL env var is truthy)."""
    return os.getenv("VERCEL", "").strip().lower() not in ("", "0", "false")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    """Runtime settings loaded from environment variables."""

    def __init__(self) -> None:
        self.serverless: bool = is_serverless_env()
        self.port: int = int(os.getenv("PORT", "8000"))
        self.llm_provider: str = os.getenv("LLM_PROVIDER", "").strip().lower()
        self.llm_api_key: str = os.getenv("LLM_API_KEY", "").strip()
        self.llm_model: str = os.getenv("LLM_MODEL", "").strip()
        self.llm_model_fast: str = os.getenv("LLM_MODEL_FAST", "").strip()
        self.llm_fallback_model: str = os.getenv("LLM_FALLBACK_MODEL", "").strip()
        self.llm_base_url: str = os.getenv("LLM_BASE_URL", "").strip().rstrip("/")

        # Optional second-provider fallback
        self.llm_fallback_provider: str = os.getenv("LLM_FALLBACK_PROVIDER", "").strip().lower()
        self.llm_fallback_api_key: str = os.getenv("LLM_FALLBACK_API_KEY", "").strip()
        self.llm_fallback_base_url: str = os.getenv("LLM_FALLBACK_BASE_URL", "").strip().rstrip("/")
        self.llm_fallback_model_name: str = os.getenv("LLM_FALLBACK_MODEL_NAME", "").strip()

        self.llm_max_concurrency: int = max(1, int(os.getenv("LLM_MAX_CONCURRENCY", "2")))
        self.llm_scan_token_budget: int = max(1000, int(os.getenv("LLM_SCAN_TOKEN_BUDGET", "25000")))
        self.llm_session_token_budget: int = max(5000, int(os.getenv("LLM_SESSION_TOKEN_BUDGET", "100000")))

        default_upload_mb = "4" if self.serverless else "10"
        raw_upload_mb = int(os.getenv("MAX_UPLOAD_MB", default_upload_mb))
        self.max_upload_mb: int = min(4, raw_upload_mb) if self.serverless else raw_upload_mb
        self.max_upload_bytes: int = self.max_upload_mb * 1024 * 1024
        self.max_upload_files: int = int(os.getenv("MAX_UPLOAD_FILES", "200"))
        self.max_zip_uncompressed_bytes: int = 30 * 1024 * 1024

        self.scan_cooldown_seconds: int = int(os.getenv("SCAN_COOLDOWN_SECONDS", "60"))
        self.rate_limit_per_ip_daily: int = int(os.getenv("RATE_LIMIT_PER_IP_DAILY", "50"))
        self.scan_history_ttl_hours: int = int(os.getenv("SCAN_HISTORY_TTL_HOURS", "24"))
        self.agent_timeout_seconds: int = int(os.getenv("AGENT_TIMEOUT_SECONDS", "25"))

        self.user_agent: str = "CyberPowerHouse-Scanner (hackathon project)"
        self.http_timeout_seconds: float = 10.0
        self.max_http_redirects: int = 5
        self.max_response_bytes: int = 2 * 1024 * 1024
        self.max_crawl_pages: int = 15
        self.max_crawl_depth: int = 2

        self.serverless_time_budget_seconds: float = float(
            os.getenv("SERVERLESS_TIME_BUDGET_SECONDS", "270")
        )

        # Phase 1 & Phase 3 additive feature/security settings (safe defaults)
        self.signing_secret: str = os.getenv("SIGNING_SECRET", "").strip()
        self.ownership_nonce_ttl_seconds: int = max(60, int(os.getenv("OWNERSHIP_NONCE_TTL_SECONDS", "3600")))
        self.enable_extra_passive_checks: bool = _env_bool("ENABLE_EXTRA_PASSIVE_CHECKS", True)
        self.enable_epss_kev: bool = _env_bool("ENABLE_EPSS_KEV", False)
        self.enable_deep_mode: bool = _env_bool("ENABLE_DEEP_MODE", False)
        self.enable_cydx_vex: bool = _env_bool("ENABLE_CYDX_VEX", True)
        self.enable_local_llm: bool = _env_bool("ENABLE_LOCAL_LLM", False)
        self.sse_heartbeat_seconds: float = max(1.0, float(os.getenv("SSE_HEARTBEAT_SECONDS", "15")))

        if self.serverless:
            tmp_root = Path("/tmp") if os.name != "nt" else Path(tempfile.gettempdir())
            self.db_path: Path = tmp_root / "cyberpowerhouse_ephemeral.db"
            self.temp_base_dir: Optional[Path] = tmp_root / "cph_scans"
            self.allow_local_sample_targets: bool = False
        else:
            self.db_path: Path = BASE_DIR / "cyberpowerhouse_ephemeral.db"
            self.temp_base_dir: Optional[Path] = None
            self.allow_local_sample_targets: bool = True

    @property
    def effective_fast_model(self) -> str:
        return self.llm_model_fast or self.llm_model

    @property
    def second_provider_configured(self) -> bool:
        has_key = bool(self.llm_fallback_api_key) or self.llm_fallback_provider in {"ollama", "lmstudio"}
        return (
            self.llm_fallback_provider in SUPPORTED_LLM_PROVIDERS
            and has_key
            and bool(self.llm_fallback_model_name)
        )

    def validate_llm_config(self) -> tuple[bool, str]:
        if not self.llm_provider:
            return False, "LLM_PROVIDER is missing. Set it to anthropic, openai, gemini, ollama, or lmstudio in .env."
        if self.llm_provider not in SUPPORTED_LLM_PROVIDERS:
            return False, f"LLM_PROVIDER '{self.llm_provider}' is invalid. Supported: anthropic, openai, gemini, ollama, lmstudio."
        if self.llm_provider in {"ollama", "lmstudio"}:
            if not self.enable_local_llm and not self.llm_base_url:
                return False, "Local LLM provider requires ENABLE_LOCAL_LLM=true or LLM_BASE_URL in .env."
        elif not self.llm_api_key or self.llm_api_key in {"your_key_here", "changeme", "xxx"}:
            return False, "LLM_API_KEY is missing or placeholder. Add your real API key to .env."
        if not self.llm_model:
            return False, "LLM_MODEL is missing. Specify a model name in .env."
        return True, ""

    @property
    def ai_configured(self) -> bool:
        ok, _ = self.validate_llm_config()
        return ok


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
