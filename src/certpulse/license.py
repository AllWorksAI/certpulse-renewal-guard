"""License handling — scheme v1 (Ed25519).

Licenses are signed offline by AllWorksAI with an Ed25519 private key that never ships in
this repository. This package bundles only the public key (``PUBLIC_KEY_HEX``) and verifies
signatures with a dependency-free RFC 8032 implementation (``certpulse/_ed25519.py``), so a
license file cannot be minted or edited without the private key.

Honest scope: the core is MIT open source, so anyone can still modify their own copy to skip
the check. The signature proves a license file was issued by AllWorksAI; it is not DRM.

License file format (JSON)::

    {"customer": "Acme", "plan": "pro", "expires": "2027-12-31",
     "endpoints": 0, "signature": "ed25519:<base64url>"}

``endpoints`` = 0 means unlimited. Only the plans in ``PAID_PLANS`` unlock anything. A license is
not tied to a machine and can not be revoked remotely before ``expires``. Legacy ``v0:`` (salted hash) signatures are rejected.
"""
from __future__ import annotations

import datetime as _dt
import base64
import json
import os
from dataclasses import dataclass
from typing import Optional, Protocol

from . import _ed25519

FREE_ENDPOINT_LIMIT = 10
PAID_PLANS = ("pro", "team")
PUBLIC_KEY_HEX = "6fbd651594cf23251511ba1947a4b3822a3ca51f010fb372936011659c303c63"
PAYLOAD_FIELDS = ("customer", "plan", "expires", "endpoints")


class Verifier(Protocol):
    def sign(self, payload: bytes) -> str: ...  # pragma: no cover
    def verify(self, payload: bytes, signature: str) -> bool: ...  # pragma: no cover


class Ed25519Verifier:
    """Verifies with a public key; signs only when constructed with the matching secret."""

    prefix = "ed25519:"

    def __init__(self, public_key: Optional[bytes] = None, secret: Optional[bytes] = None):
        if secret is not None and public_key is None:
            public_key = _ed25519.public_key(secret)
        self.public_key = public_key if public_key is not None else bytes.fromhex(PUBLIC_KEY_HEX)
        self.secret = secret

    def sign(self, payload: bytes) -> str:
        if self.secret is None:
            raise LicenseError("signing requires the AllWorksAI private key")
        sig = _ed25519.sign(self.secret, payload)
        return self.prefix + base64.urlsafe_b64encode(sig).decode().rstrip("=")

    def verify(self, payload: bytes, signature: str) -> bool:
        if not isinstance(signature, str) or not signature.startswith(self.prefix):
            return False
        raw = signature[len(self.prefix):]
        try:
            sig = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except (ValueError, TypeError):
            return False
        return _ed25519.verify(self.public_key, payload, sig)


@dataclass
class License:
    customer: str
    plan: str
    expires: str
    endpoints: int = 0

    @property
    def endpoint_limit(self) -> Optional[int]:
        if not self.is_pro:
            return FREE_ENDPOINT_LIMIT
        return None if not self.endpoints else int(self.endpoints)

    @property
    def is_pro(self) -> bool:
        return self.plan in PAID_PLANS


class LicenseError(Exception):
    pass


def canonical_payload(data: dict) -> bytes:
    return json.dumps({k: data.get(k) for k in PAYLOAD_FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def make_license(customer: str, plan: str, expires: str, endpoints: int = 0,
                 verifier: Optional[Verifier] = None) -> dict:
    """Mint a license. ``verifier`` must hold the private key (``Ed25519Verifier(secret=...)``)."""
    verifier = verifier or Ed25519Verifier()
    data = {"customer": customer, "plan": plan, "expires": expires, "endpoints": endpoints}
    data["signature"] = verifier.sign(canonical_payload(data))
    return data


def parse_license(text: str, verifier: Optional[Verifier] = None, today: Optional[_dt.date] = None) -> License:
    verifier = verifier or Ed25519Verifier()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LicenseError(f"license is not valid JSON: {e}") from e
    if not isinstance(data, dict):
        raise LicenseError("license is not a JSON object")
    missing = [k for k in PAYLOAD_FIELDS if k not in data]
    if missing:
        raise LicenseError(f"license missing fields: {missing}")
    if not verifier.verify(canonical_payload(data), data.get("signature", "")):
        raise LicenseError("license signature invalid")
    today = today or _dt.date.today()
    try:
        exp = _dt.date.fromisoformat(str(data["expires"]))
    except ValueError as e:
        raise LicenseError("license 'expires' must be YYYY-MM-DD") from e
    if exp < today:
        raise LicenseError(f"license expired on {exp}")
    return License(customer=data["customer"], plan=data["plan"], expires=str(data["expires"]),
                   endpoints=int(data.get("endpoints") or 0))


def load_license(path_or_json: Optional[str]) -> Optional[License]:
    """Accepts a file path or raw JSON (useful for CI secrets). Falls back to $CERTPULSE_LICENSE."""
    src = path_or_json or os.environ.get("CERTPULSE_LICENSE")
    if not src:
        return None
    src = src.strip().removeprefix("\ufeff")  # a BOM, as some Windows tools write
    if src.startswith("{"):
        return parse_license(src)
    try:
        with open(os.path.expanduser(src), encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, ValueError) as e:
        # Do not echo src: it may be a mangled license secret rather than a path.
        raise LicenseError(f"license file can not be read: {getattr(e, 'strerror', None) or type(e).__name__}") from None
    return parse_license(text)
