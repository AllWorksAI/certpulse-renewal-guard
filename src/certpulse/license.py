"""License handling — scheme v0 (pilot).

HONEST NOTE: v0 is an *integrity/format* check, not cryptographic proof of purchase.
The signature is ``sha256(LICENSE_V0_SALT + canonical_payload)``; the salt ships in this
source file, so anyone who reads it can mint a license. Pro is offered as a paid pilot on
an honor basis. TODO(v1): replace ``V0HashVerifier`` with an Ed25519 verifier (optional
``cryptography`` dependency) using a bundled public key; the ``Verifier`` interface below
is the plug-in point and does not need to change.

License file format (JSON)::

    {"customer": "Acme", "plan": "pro", "expires": "2027-12-31",
     "endpoints": 0, "signature": "v0:<hex>"}

``endpoints`` = 0 means unlimited.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Optional, Protocol

FREE_ENDPOINT_LIMIT = 10
LICENSE_V0_SALT = b"certpulse-license-v0"
PAYLOAD_FIELDS = ("customer", "plan", "expires", "endpoints")


class Verifier(Protocol):
    def sign(self, payload: bytes) -> str: ...  # pragma: no cover
    def verify(self, payload: bytes, signature: str) -> bool: ...  # pragma: no cover


class V0HashVerifier:
    prefix = "v0:"

    def sign(self, payload: bytes) -> str:
        return self.prefix + hashlib.sha256(LICENSE_V0_SALT + payload).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        import hmac

        return hmac.compare_digest(self.sign(payload), signature or "")


@dataclass
class License:
    customer: str
    plan: str
    expires: str
    endpoints: int = 0

    @property
    def endpoint_limit(self) -> Optional[int]:
        return None if not self.endpoints else int(self.endpoints)

    @property
    def is_pro(self) -> bool:
        return self.plan in ("pro", "team")


class LicenseError(Exception):
    pass


def canonical_payload(data: dict) -> bytes:
    return json.dumps({k: data.get(k) for k in PAYLOAD_FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def make_license(customer: str, plan: str, expires: str, endpoints: int = 0,
                 verifier: Optional[Verifier] = None) -> dict:
    verifier = verifier or V0HashVerifier()
    data = {"customer": customer, "plan": plan, "expires": expires, "endpoints": endpoints}
    data["signature"] = verifier.sign(canonical_payload(data))
    return data


def parse_license(text: str, verifier: Optional[Verifier] = None, today: Optional[_dt.date] = None) -> License:
    verifier = verifier or V0HashVerifier()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LicenseError(f"license is not valid JSON: {e}") from e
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
    src = src.strip()
    text = src if src.startswith("{") else open(os.path.expanduser(src), encoding="utf-8").read()
    return parse_license(text)
