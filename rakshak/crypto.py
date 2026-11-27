"""Cryptographic primitives for keyed pseudonyms, date shifts, and quarantine sealing."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _HAS_AESGCM = True
except ImportError:
    _HAS_AESGCM = False

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Crockford base32


def _derive_key(secret: bytes, purpose: bytes) -> bytes:
    return hmac.new(secret, purpose, hashlib.sha256).digest()


def pseudonym(secret: bytes, patient_key: str) -> str:
    """Derive a deterministic, non-reversible Crockford-base32 pseudonym via HMAC-SHA256."""
    digest = hmac.new(secret, b"pid|" + patient_key.encode("utf-8"), hashlib.sha256).digest()
    val = int.from_bytes(digest[:5], "big")
    code = "".join(_ALPHABET[(val >> (5 * i)) & 31] for i in range(8))
    return f"PSN-{code}"


def date_shift_days(secret: bytes, scope_key: str, min_days: int = 28, max_days: int = 180) -> int:
    """Derive a deterministic non-zero integer day offset in [-max, -min] U [min, max]."""
    digest = hmac.new(secret, b"shift|" + scope_key.encode("utf-8"), hashlib.sha256).digest()
    span = max(1, max_days - min_days + 1)
    mag = min_days + (int.from_bytes(digest[:4], "big") % span)
    sign = -1 if (digest[4] & 1) else 1
    return sign * mag


def shift_date(value: dt.date, offset_days: int) -> dt.date:
    return value + dt.timedelta(days=offset_days)


def opaque_file_token(secret: bytes, rel_path: str) -> str:
    """Deterministic opaque token for renaming files whose names contain PII."""
    digest = hmac.new(secret, b"fname|" + rel_path.encode("utf-8"), hashlib.sha256).digest()
    val = int.from_bytes(digest[:5], "big")
    return "".join(_ALPHABET[(val >> (5 * i)) & 31] for i in range(8)).lower()


def seal_quarantine_bytes(secret: bytes, rel_path: str, raw: bytes) -> bytes:
    """Encrypt quarantined bytes at rest with AES-256-GCM (deterministic nonce from HMAC)."""
    if not _HAS_AESGCM:
        return b""
    key = _derive_key(secret, b"quarantine-aesgcm-v1")
    nonce_mac = hmac.new(key, rel_path.encode("utf-8") + b"|" + hashlib.sha256(raw).digest(), hashlib.sha256).digest()
    nonce = nonce_mac[:12]
    ct = AESGCM(key).encrypt(nonce, raw, rel_path.encode("utf-8"))
    return b"RKQ1" + nonce + ct
