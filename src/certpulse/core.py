"""Core certificate fetching and status evaluation (stdlib only)."""
from __future__ import annotations

import datetime as _dt
import os
import socket
import ssl
import tempfile
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

OK = "OK"
RENEWAL_OVERDUE = "RENEWAL_OVERDUE"
ISSUED_TOO_EARLY = "ISSUED_BEFORE_EXPECTED"
EXPIRING_CRITICAL = "EXPIRING_CRITICAL"
EXPIRED = "EXPIRED"
HOSTNAME_MISMATCH = "HOSTNAME_MISMATCH"
HANDSHAKE_ERROR = "HANDSHAKE_ERROR"

SEVERITY = {
    OK: 0,
    RENEWAL_OVERDUE: 1,
    ISSUED_TOO_EARLY: 1,
    EXPIRING_CRITICAL: 2,
    EXPIRED: 2,
    HOSTNAME_MISMATCH: 2,
    HANDSHAKE_ERROR: 2,
}
SEVERITY_LABEL = {0: "ok", 1: "warning", 2: "critical"}


@dataclass
class Endpoint:
    host: str
    port: int = 443
    server_name: Optional[str] = None  # SNI override
    renew_at_fraction: Optional[float] = None
    critical_days: Optional[float] = None
    expected_min_issued_after: Optional[str] = None  # ISO date/datetime

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}" if self.port != 443 else self.host

    @property
    def sni(self) -> str:
        return self.server_name or self.host


@dataclass
class Policy:
    renew_at_fraction: float = 2.0 / 3.0
    critical_days: float = 7.0
    timeout: float = 10.0


@dataclass
class Result:
    endpoint: str
    status: str
    severity: str
    detail: str = ""
    issuer: Optional[str] = None
    subject: Optional[str] = None
    sans: list = field(default_factory=list)
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    lifetime_days: Optional[float] = None
    days_remaining: Optional[float] = None
    elapsed_fraction: Optional[float] = None

    def to_dict(self) -> dict:
        return asdict(self)


def parse_endpoint(spec: str) -> Endpoint:
    spec = spec.strip()
    if spec.startswith("https://"):
        spec = spec[len("https://"):].split("/", 1)[0]
    host, port = spec, 443
    if spec.startswith("["):  # [ipv6]:port
        h, _, rest = spec[1:].partition("]")
        host = h
        if rest.startswith(":"):
            port = int(rest[1:])
    elif spec.count(":") == 1:
        host, p = spec.split(":")
        port = int(p)
    return Endpoint(host=host, port=port)


def _parse_cert_time(value: str) -> _dt.datetime:
    return _dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=_dt.timezone.utc)


def _parse_iso(value: str) -> _dt.datetime:
    d = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d


def _name_to_str(name: Any) -> Optional[str]:
    if not name:
        return None
    parts = []
    for rdn in name:
        for k, v in rdn:
            if k in ("commonName", "organizationName"):
                parts.append(f"{'CN' if k == 'commonName' else 'O'}={v}")
    return ", ".join(parts) or None


def _sans(cert: dict) -> list:
    return [v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address")]


def hostname_matches(hostname: str, names: list) -> bool:
    hostname = hostname.lower().rstrip(".")
    for name in names:
        n = name.lower().rstrip(".")
        if n == hostname:
            return True
        if n.startswith("*.") and "." in hostname:
            if hostname.split(".", 1)[1] == n[2:]:
                return True
    return False


def evaluate(cert: dict, endpoint: Endpoint, policy: Policy, now: Optional[_dt.datetime] = None,
             verify_error: Optional[str] = None) -> Result:
    """Apply status rules to a decoded certificate dict (ssl.getpeercert() format)."""
    now = now or _dt.datetime.now(_dt.timezone.utc)
    nb = _parse_cert_time(cert["notBefore"])
    na = _parse_cert_time(cert["notAfter"])
    lifetime = (na - nb).total_seconds()
    elapsed = (now - nb).total_seconds()
    frac = elapsed / lifetime if lifetime > 0 else 1.0
    remaining_days = (na - now).total_seconds() / 86400.0
    renew_frac = endpoint.renew_at_fraction if endpoint.renew_at_fraction is not None else policy.renew_at_fraction
    crit_days = endpoint.critical_days if endpoint.critical_days is not None else policy.critical_days
    sans = _sans(cert)

    def mk(status: str, detail: str) -> Result:
        return Result(
            endpoint=endpoint.label, status=status, severity=SEVERITY_LABEL[SEVERITY[status]],
            detail=detail, issuer=_name_to_str(cert.get("issuer")), subject=_name_to_str(cert.get("subject")),
            sans=sans, not_before=nb.isoformat(), not_after=na.isoformat(),
            lifetime_days=round(lifetime / 86400.0, 2), days_remaining=round(remaining_days, 2),
            elapsed_fraction=round(frac, 4),
        )

    if remaining_days <= 0:
        return mk(EXPIRED, f"expired {abs(remaining_days):.1f} days ago")
    if (verify_error == "hostname") or (sans and not hostname_matches(endpoint.sni, sans)):
        return mk(HOSTNAME_MISMATCH, f"{endpoint.sni} not in SANs {sans}")
    if remaining_days < crit_days:
        return mk(EXPIRING_CRITICAL, f"{remaining_days:.1f} days left (< {crit_days:g})")
    if frac >= renew_frac:
        return mk(RENEWAL_OVERDUE,
                  f"{frac:.0%} of {lifetime / 86400:.0f}-day lifetime elapsed (renew_at {renew_frac:.0%}); "
                  "renewal automation has likely failed")
    if endpoint.expected_min_issued_after:
        try:
            min_issued = _parse_iso(endpoint.expected_min_issued_after)
            if nb < min_issued:
                return mk(ISSUED_TOO_EARLY,
                          f"served cert issued {nb.date()} before expected {min_issued.date()}; "
                          "new cert may not be deployed/reloaded")
        except ValueError:
            pass
    if verify_error:
        return mk(HANDSHAKE_ERROR, f"certificate verification failed: {verify_error}")
    return mk(OK, f"{remaining_days:.0f} days left, {frac:.0%} of lifetime elapsed")


def _decode_der(der: bytes) -> dict:
    """Decode a DER cert into getpeercert() dict format via CPython's internal helper."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    finally:
        os.unlink(path)


def fetch_cert(endpoint: Endpoint, timeout: float = 10.0) -> tuple[dict, Optional[str]]:
    """Return (cert_dict, verify_error). verify_error is None, 'hostname', or a message."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=endpoint.sni) as tls:
                return tls.getpeercert(), None
    except ssl.SSLCertVerificationError as e:
        code = getattr(e, "verify_code", None)
        verr = "hostname" if code == 62 else (getattr(e, "verify_message", None) or str(e))
    # Re-fetch without verification so we can still report dates/issuer.
    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False
    ctx2.verify_mode = ssl.CERT_NONE
    with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout) as sock:
        with ctx2.wrap_socket(sock, server_hostname=endpoint.sni) as tls:
            der = tls.getpeercert(binary_form=True)
    return _decode_der(der), verr


def check_endpoint(endpoint: Endpoint, policy: Policy, fetcher=fetch_cert, now=None) -> Result:
    try:
        cert, verr = fetcher(endpoint, policy.timeout)
    except Exception as e:  # noqa: BLE001 - any network/TLS failure is reported
        return Result(endpoint=endpoint.label, status=HANDSHAKE_ERROR, severity="critical",
                      detail=f"{type(e).__name__}: {e}")
    if verr and verr not in ("hostname",) and "expired" in str(verr).lower():
        verr = None  # let date rules report EXPIRED
    try:
        return evaluate(cert, endpoint, policy, now=now, verify_error=verr)
    except Exception as e:  # noqa: BLE001
        return Result(endpoint=endpoint.label, status=HANDSHAKE_ERROR, severity="critical",
                      detail=f"could not parse certificate: {e}")


def exit_code(results: list) -> int:
    return max((SEVERITY.get(r.status, 2) for r in results), default=0)
