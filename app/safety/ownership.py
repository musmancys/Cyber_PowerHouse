"""Verified-owner checks for enabling safe light probing (deterministic + per-session nonce)."""
from __future__ import annotations

import hashlib
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

import dns.resolver
from bs4 import BeautifulSoup

from app.config import get_settings
from app.safety.ssrf import safe_fetch, validate_url_ssrf

# (session_id, origin) -> (token, expires_monotonic, expires_iso)
_NONCE_STORE: dict[tuple[str, str], tuple[str, float, str]] = {}


def _origin_for(target_url: str) -> str:
    parsed = urlparse(target_url.strip())
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def generate_verification_token(target_url: str) -> str:
    """Generate a deterministic, non-secret verification token for a target origin (legacy/compat)."""
    origin = _origin_for(target_url)
    digest = hashlib.sha256(f"cph-verify:{origin}".encode("utf-8")).hexdigest()[:20]
    return f"cph-verify-{digest}"


def generate_nonce_verification_token(
    target_url: str, session_id: str, ttl_seconds: int | None = None
) -> tuple[str, str]:
    """Generate a per-session random nonce token with expiry for ownership verification."""
    settings = get_settings()
    ttl = ttl_seconds if ttl_seconds is not None else settings.ownership_nonce_ttl_seconds
    origin = _origin_for(target_url)
    sid = session_id or "anon"

    # Purge expired entries opportunistically
    now_mono = time.monotonic()
    for k in [key for key, val in _NONCE_STORE.items() if val[1] <= now_mono]:
        _NONCE_STORE.pop(k, None)

    token = f"cph-nonce-{secrets.token_hex(12)}"
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl)
    expires_iso = expires_at.isoformat()
    _NONCE_STORE[(sid, origin)] = (token, now_mono + ttl, expires_iso)
    return token, expires_iso


def get_active_nonce_token(target_url: str, session_id: str) -> str | None:
    """Return active non-expired nonce token for (session_id, origin), if any."""
    origin = _origin_for(target_url)
    entry = _NONCE_STORE.get((session_id or "anon", origin))
    if not entry:
        return None
    token, exp_mono, _ = entry
    if time.monotonic() > exp_mono:
        _NONCE_STORE.pop((session_id or "anon", origin), None)
        return None
    return token


async def verify_site_ownership(
    target_url: str,
    *,
    allow_local_sample: bool = False,
    session_id: str = "",
) -> tuple[bool, str | None, str]:
    """Verify ownership via meta tag, /.well-known/cyberpowerhouse-verify.txt, or DNS TXT.

    Accepts either an active per-session nonce token or the legacy deterministic token.
    Returns (verified, method, primary_expected_token).
    """
    normalized = validate_url_ssrf(target_url, allow_local_sample=allow_local_sample)
    legacy_token = generate_verification_token(normalized)
    nonce_token = get_active_nonce_token(normalized, session_id) if session_id else None
    accepted_tokens = [t for t in (nonce_token, legacy_token) if t]
    primary_token = nonce_token or legacy_token

    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""

    # 1. Check /.well-known/cyberpowerhouse-verify.txt
    well_known_url = urljoin(f"{parsed.scheme}://{parsed.netloc}/", ".well-known/cyberpowerhouse-verify.txt")
    try:
        resp, _ = await safe_fetch(well_known_url, allow_local_sample=allow_local_sample, timeout=6.0)
        if resp.status_code == 200:
            for tok in accepted_tokens:
                if tok in resp.text:
                    return True, "well-known", tok
    except Exception:
        pass

    # 2. Check HTML <meta name="cyberpowerhouse-verify" content="<token>">
    try:
        resp, _ = await safe_fetch(normalized, allow_local_sample=allow_local_sample, timeout=6.0)
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, "html.parser")
            meta = soup.find("meta", attrs={"name": "cyberpowerhouse-verify"})
            meta_val = meta.get("content", "").strip() if meta else ""
            for tok in accepted_tokens:
                if meta_val == tok:
                    return True, "meta-tag", tok
    except Exception:
        pass

    # 3. Check DNS TXT record
    if hostname and hostname not in {"localhost", "127.0.0.1"}:
        try:
            answers = dns.resolver.resolve(hostname, "TXT", lifetime=4.0)
            for rdata in answers:
                txt_val = "".join(
                    s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, "strings", [str(rdata)])
                )
                for tok in accepted_tokens:
                    if f"cyberpowerhouse-verify={tok}" in txt_val or tok in txt_val:
                        return True, "dns-txt", tok
        except Exception:
            pass

    return False, None, primary_token
