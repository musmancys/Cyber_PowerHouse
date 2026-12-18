"""HMAC-SHA256 signing and verification for exported ScanResult payloads and badges."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from app.config import get_settings
from app.models import ScanResult

_EPHEMERAL_SECRET: bytes = secrets.token_bytes(32)


def get_signing_secret() -> bytes:
    """Return configured SIGNING_SECRET or process-ephemeral secret."""
    configured = get_settings().signing_secret
    if configured:
        return configured.encode("utf-8")
    return _EPHEMERAL_SECRET


def _canonical_scan_bytes(res: ScanResult) -> bytes:
    data = res.model_dump(mode="json", exclude={"signature", "signature_verified"})
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_scan_signature(res: ScanResult) -> str:
    """Compute HMAC-SHA256 hex signature for a ScanResult."""
    return hmac.new(get_signing_secret(), _canonical_scan_bytes(res), hashlib.sha256).hexdigest()


def sign_scan_result(res: ScanResult) -> ScanResult:
    """Attach an HMAC signature and mark signature_verified=True."""
    res.signature = compute_scan_signature(res)
    res.signature_verified = True
    return res


def verify_scan_signature(res: ScanResult) -> tuple[bool, bool]:
    """Verify ScanResult signature.

    Returns (has_signature, is_valid).
    """
    sig = (res.signature or "").strip()
    if not sig:
        return False, False
    expected = compute_scan_signature(res)
    return True, hmac.compare_digest(sig, expected)
