"""Offline Ed25519 license verification (zero external deps).

Token format (v2):
    FS2.<base64url-json-payload>.<base64url-ed25519-sig64>

Security boundary (be honest with buyers & reviewers):
- This client embeds ONLY a 32-byte Ed25519 public key (no private seed ever ships
  in src/, .pyz, or .whl). An attacker cannot forge a valid FS2 signature without
  the author's private seed.
- Runtime verification ignores FRAMESPEC_PUBLIC_KEY environment overrides so users
  cannot swap in their own public key to self-sign licenses.
- Because FrameSpec is distributed as pure Python, offline license checks cannot
  stop a user who edits the Python source directly. This is an inherent limitation
  of source-distributed Python software.
- The pure-Python Ed25519 module is non-constant-time and intended strictly for
  client-side signature verification. Use `cryptography` (or a hardware key) on the
  author's private signing machine.
"""

import base64
import datetime
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import ed25519_pure

# Hardcoded production Ed25519 public key (32 bytes hex).
# The matching private signing seed is stored strictly offline by the author
# and never ships in src/, .pyz, .whl, or the public repository.
PRODUCT_PUBLIC_KEY_HEX = "477c7d4fd8601f7861c84398c2277b37f6628715beb774d13f664e9f57b7b9a4"
IS_DEMO_PUBLIC_KEY = False

VALID_TIERS = ("community", "pro", "team")
TIER_RANK = {"community": 0, "pro": 1, "team": 2}


class LicensingError(Exception):
    """Raised when a locked feature is invoked without a sufficient offline license."""

    def __init__(self, message: str, *, required_tier: str = "pro", feature: str = "") -> None:
        super().__init__(message)
        self.required_tier = required_tier
        self.feature = feature


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def generate_keypair_hex() -> Tuple[str, str]:
    """Generate a new (private_seed_hex, public_key_hex) Ed25519 pair."""
    seed, pub = ed25519_pure.generate_keypair()
    return seed.hex(), pub.hex()


def issue_license(
    email: str,
    tier: str = "pro",
    seats: int = 1,
    updates_until: Optional[str] = None,
    expires_at: Optional[str] = None,
    seed_hex: Optional[str] = None,
    order_id: str = "",
) -> str:
    """Sign an offline FS2 license token using an explicit 32-byte Ed25519 private seed."""
    tier_l = tier.strip().lower()
    if tier_l not in VALID_TIERS:
        raise ValueError(f"Invalid tier '{tier}'. Expected one of {VALID_TIERS}")
    if not email.strip() or "@" not in email:
        raise ValueError("A valid email is required to issue a license.")

    raw_seed_hex = (seed_hex or os.environ.get("FRAMESPEC_LICENSE_SEED") or "").strip()
    if not raw_seed_hex:
        raise ValueError(
            "Private signing seed required. Pass seed_hex explicitly or set FRAMESPEC_LICENSE_SEED "
            "(FrameSpec ships no embedded signing key)."
        )
    try:
        seed = bytes.fromhex(raw_seed_hex)
    except ValueError as exc:
        raise ValueError("seed_hex must be valid 64-char hexadecimal string.") from exc
    if len(seed) != 32:
        raise ValueError(f"Ed25519 private seed must be 32 bytes (64 hex chars), got {len(seed)} bytes.")

    issued = datetime.date.today().isoformat()
    if updates_until is None:
        updates_until = (datetime.date.today() + datetime.timedelta(days=365)).isoformat()

    payload: Dict[str, Any] = {
        "v": 2,
        "alg": "Ed25519",
        "email": email.strip(),
        "tier": tier_l,
        "seats": max(1, int(seats)),
        "issued_at": issued,
        "updates_until": updates_until,
    }
    if expires_at:
        payload["expires_at"] = expires_at.strip()
    if order_id.strip():
        payload["order_id"] = order_id.strip()

    raw_p = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_p = _b64e(raw_p)
    msg = f"FS2.{b64_p}".encode("ascii")
    sig = ed25519_pure.sign(seed, msg)
    return f"FS2.{b64_p}.{_b64e(sig)}"


def verify_license(token: str, public_key_hex: Optional[str] = None) -> Dict[str, Any]:
    """Verify an offline FS2 (Ed25519) license token.

    Never reads FRAMESPEC_PUBLIC_KEY from environment variables. The optional
    public_key_hex argument exists solely for unit tests and explicit CLI
    `license verify --pubkey`.
    """
    tok = (token or "").strip()
    parts = tok.split(".")
    if parts and parts[0] == "FS1":
        return {
            "valid": False,
            "tier": "community",
            "reason": "Legacy FS1 (HMAC dev) token is no longer accepted. Please upgrade to FS2 (Ed25519).",
        }
    if len(parts) != 3 or parts[0] != "FS2":
        return {
            "valid": False,
            "tier": "community",
            "reason": "Malformed license format (expected FS2.<payload>.<ed25519_sig>).",
        }
    b64_p, b64_s = parts[1], parts[2]
    pk_hex = (public_key_hex if public_key_hex is not None else PRODUCT_PUBLIC_KEY_HEX).strip()
    try:
        pub = bytes.fromhex(pk_hex)
        sig = _b64d(b64_s)
    except Exception:
        return {"valid": False, "tier": "community", "reason": "Invalid public key or signature encoding."}
    if not ed25519_pure.verify(pub, f"FS2.{b64_p}".encode("ascii"), sig):
        return {
            "valid": False,
            "tier": "community",
            "reason": "Invalid Ed25519 signature (tampered payload or wrong public key).",
        }
    try:
        payload = json.loads(_b64d(b64_p).decode("utf-8"))
    except Exception as exc:
        return {"valid": False, "tier": "community", "reason": f"Corrupt license payload: {exc}"}
    tier = str(payload.get("tier", "community")).lower()
    if tier not in VALID_TIERS:
        return {"valid": False, "tier": "community", "reason": f"Unknown tier: {tier}"}

    today = datetime.date.today().isoformat()
    expires_at = str(payload.get("expires_at", "")).strip()
    if expires_at and expires_at < today:
        return {
            "valid": False,
            "tier": "community",
            "reason": f"License expired on {expires_at}.",
            "expires_at": expires_at,
        }

    updates_until = str(payload.get("updates_until", ""))
    updates_active = (not updates_until) or (updates_until >= today)
    return {
        "valid": True,
        "alg": "Ed25519",
        "tier": tier,
        "email": payload.get("email", ""),
        "seats": payload.get("seats", 1),
        "order_id": payload.get("order_id", ""),
        "issued_at": payload.get("issued_at", ""),
        "updates_until": updates_until,
        "expires_at": expires_at,
        "updates_active": updates_active,
        "is_demo_public_key": IS_DEMO_PUBLIC_KEY if public_key_hex is None else False,
        "note": (
            "Offline Ed25519 perpetual license valid (update window active)"
            if updates_active
            else "Perpetual version valid; update window expired"
        ),
    }


def get_active_license_status() -> Dict[str, Any]:
    """Check FRAMESPEC_LICENSE env var or ~/.framespec/license.key against hardcoded PRODUCT_PUBLIC_KEY_HEX."""
    env_tok = os.environ.get("FRAMESPEC_LICENSE", "").strip()
    if env_tok:
        res = verify_license(env_tok)
        res["source"] = "env:FRAMESPEC_LICENSE"
        res["is_demo_public_key"] = IS_DEMO_PUBLIC_KEY
        return res
    key_path = Path.home() / ".framespec" / "license.key"
    if key_path.is_file():
        res = verify_license(key_path.read_text(encoding="utf-8", errors="ignore").strip())
        res["source"] = str(key_path)
        res["is_demo_public_key"] = IS_DEMO_PUBLIC_KEY
        return res
    return {
        "valid": True,
        "alg": "Ed25519",
        "tier": "community",
        "email": "",
        "seats": 1,
        "source": "default",
        "is_demo_public_key": IS_DEMO_PUBLIC_KEY,
        "note": "Running Community evaluation tier (set FRAMESPEC_LICENSE or ~/.framespec/license.key to unlock Pro).",
    }


def require_tier(
    min_tier: str = "pro",
    *,
    feature: str = "",
    is_demo: bool = False,
) -> Dict[str, Any]:
    """Enforce minimum license tier for Pro features (built-in demos are always unlocked)."""
    if is_demo:
        return {"valid": True, "tier": "demo", "bypass": True}
    target = min_tier.strip().lower()
    needed = TIER_RANK.get(target, 1)
    status = get_active_license_status()
    current_tier = str(status.get("tier", "community")).lower()
    current_rank = TIER_RANK.get(current_tier, 0) if status.get("valid") else -1
    if current_rank < needed:
        feat_txt = f" [{feature}]" if feature else ""
        reason = status.get("reason", "")
        detail = f"（当前原因：{reason}）" if reason else ""
        raise LicensingError(
            f"此功能{feat_txt}需要 {target.upper()} 及以上离线授权{detail}。"
            f" This feature{feat_txt} requires a valid {target.upper()} offline license. "
            "Set FRAMESPEC_LICENSE or save your FS2 key to ~/.framespec/license.key "
            "(built-in demo datasets remain unlocked for evaluation).",
            required_tier=target,
            feature=feature,
        )
    return status
