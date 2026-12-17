#!/usr/bin/env python3
"""Seller tool: sign one license. It needs the private key, which is not in this repository.

stdin:  {"customer": "Acme", "plan": "pro", "expires": "2027-12-31", "entitlement": {"endpoints": 0}}
stdout: the license JSON, and nothing else
env:    NEWBIZ_LICENSE_KEY_FILE        file with the hex Ed25519 seed
        NEWBIZ_LICENSE_PUBLIC_KEY_HEX  tests only: verify against this key, not the bundled one
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from certpulse.license import (PAID_PLANS, PUBLIC_KEY_HEX, Ed25519Verifier, LicenseError,  # noqa: E402
                               make_license, parse_license)


def hex_key(text: str, what: str) -> bytes:
    try:
        key = bytes.fromhex(text.strip())
    except ValueError:
        key = b""
    if len(key) != 32:
        raise LicenseError(f"{what} must be 32 bytes in hex")  # never include the text itself
    return key


def issue(order) -> dict:
    if not isinstance(order, dict):
        raise LicenseError("stdin must be one JSON object")
    customer, plan, expires = (order.get(k) for k in ("customer", "plan", "expires"))
    if not isinstance(customer, str) or not customer.strip():
        raise LicenseError("customer must be a non-empty string")
    if plan not in PAID_PLANS:
        raise LicenseError(f"plan must be one of {', '.join(PAID_PLANS)}")
    if not isinstance(expires, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires):
        raise LicenseError("expires must be a YYYY-MM-DD string")
    entitlement = order.get("entitlement")
    endpoints = entitlement.get("endpoints") if isinstance(entitlement, dict) else None
    if type(endpoints) is not int or endpoints < 0:
        raise LicenseError("entitlement.endpoints must be an integer, 0 for unlimited")

    key_file = os.environ.get("NEWBIZ_LICENSE_KEY_FILE")
    if not key_file:
        raise LicenseError("NEWBIZ_LICENSE_KEY_FILE is not set")
    with open(key_file, encoding="ascii", errors="replace") as f:
        seed = hex_key(f.read(), "the seed in NEWBIZ_LICENSE_KEY_FILE")
    public = hex_key(os.environ.get("NEWBIZ_LICENSE_PUBLIC_KEY_HEX") or PUBLIC_KEY_HEX, "the public key")
    signer = Ed25519Verifier(secret=seed)
    if signer.public_key != public:
        raise LicenseError("the seed does not match the public key that customers verify with")
    lic = make_license(customer, plan, expires, endpoints, verifier=signer)
    parse_license(json.dumps(lic), verifier=Ed25519Verifier(public_key=public))  # signature, date, not expired
    return lic


def main() -> int:
    try:
        lic = issue(json.load(sys.stdin))
    except json.JSONDecodeError as e:
        print(f"issue_license: stdin is not valid JSON: {e}", file=sys.stderr)
    except (LicenseError, OSError, UnicodeDecodeError) as e:
        print(f"issue_license: {e}", file=sys.stderr)
    else:
        print(json.dumps(lic))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
