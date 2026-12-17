"""Core certificate fetching and status evaluation (stdlib only)."""
from __future__ import annotations

import datetime as _dt
import errno
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict, replace
from typing import Any, Optional

OK = "OK"
RENEWAL_OVERDUE = "RENEWAL_OVERDUE"
ISSUED_TOO_EARLY = "ISSUED_BEFORE_EXPECTED"
EXPIRING_CRITICAL = "EXPIRING_CRITICAL"
EXPIRED = "EXPIRED"
HOSTNAME_MISMATCH = "HOSTNAME_MISMATCH"
HANDSHAKE_ERROR = "HANDSHAKE_ERROR"
NOT_CHECKED = "NOT_CHECKED"

SEVERITY = {
    OK: 0,
    RENEWAL_OVERDUE: 1,
    ISSUED_TOO_EARLY: 1,
    EXPIRING_CRITICAL: 2,
    EXPIRED: 2,
    HOSTNAME_MISMATCH: 2,
    HANDSHAKE_ERROR: 2,
    NOT_CHECKED: 2,  # unknown state: never report it as success
}
SEVERITY_LABEL = {0: "ok", 1: "warning", 2: "critical"}

# Which status describes an endpoint whose addresses disagree: the first in the order of the README table.
PRECEDENCE = (EXPIRED, HOSTNAME_MISMATCH, HANDSHAKE_ERROR, EXPIRING_CRITICAL, RENEWAL_OVERDUE, ISSUED_TOO_EARLY, OK)
NO_ANSWER, NO_ROUTE = "NO_ANSWER", "NO_ROUTE"  # only used for single addresses, never for an endpoint
NO_ROUTE_ERRNOS = (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)

RETRY_DELAYS = (1.0, 2.0)  # seconds before the 2nd and 3rd attempt
AUTOMATED_MAX_DAYS = 100  # longer certs are often renewed by hand, so do not blame automation


class ConfigError(ValueError):
    """The configuration or command line can not be used as written."""


@dataclass
class Endpoint:
    host: str
    port: int = 443
    server_name: Optional[str] = None  # SNI override
    renew_at_fraction: Optional[float] = None
    grace_fraction: Optional[float] = None
    critical_days: Optional[float] = None
    expected_min_issued_after: Optional[str] = None  # ISO date/datetime

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}" if self.port != 443 else self.host

    @property
    def sni(self) -> str:
        # A trailing dot only means "absolute name" in DNS; it is neither sent as SNI nor part of a certificate.
        return (self.server_name or self.host).removesuffix(".")


@dataclass
class Policy:
    """Global settings. None means "scale with the certificate lifetime" (see thresholds())."""

    renew_at_fraction: Optional[float] = None
    grace_fraction: Optional[float] = None
    critical_days: Optional[float] = None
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
    addresses: list = field(default_factory=list)  # one {"address", "status", "detail"} per resolved address

    def to_dict(self) -> dict:
        return asdict(self)


def parse_port(value: Any, where: str) -> int:
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise ConfigError(f"{where}: port must be a number from 1 to 65535, got {value!r}")
    return int(value)


def parse_endpoint(spec: str) -> Endpoint:
    """Parse host, host:port, [ipv6]:port, a bare IPv6 address or an https:// URL."""
    where = f"endpoint {spec!r}"
    rest = spec.strip()
    scheme, sep, after = rest.partition("://")
    if sep:
        if scheme.lower() != "https":
            raise ConfigError(f"{where}: only https:// URLs or host[:port] can be checked")
        rest = re.split(r"[/?#]", after, maxsplit=1)[0]
    m = re.fullmatch(r"\[([^\[\]]*)\](?::(.*))?", rest)
    if m or rest.count(":") > 1:
        host, port = m.groups() if m else (rest, None)
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ConfigError(f"{where}: not a valid IPv6 address") from None
    else:
        host, sep, port = rest.partition(":")
        port = port if sep else None
        if not host or re.search(r"[\s/?#@,\[\]{}'\"]", host):
            raise ConfigError(f"{where}: expected host[:port]")
    return Endpoint(host=host, port=443 if port is None else parse_port(port, where))


def _parse_cert_time(value: str) -> _dt.datetime:
    return _dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=_dt.timezone.utc)


def _parse_iso(value: str) -> _dt.datetime:
    d = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d


def thresholds(lifetime_days: float, endpoint: Endpoint, policy: Policy) -> tuple[float, float, float]:
    """Return (renew_at_fraction, grace_fraction, critical_days) for a cert of this lifetime.

    Explicit settings are used as they are (endpoint first, then global). The defaults scale:
    renewal at 1/2 of lifetimes under 10 days, else 2/3; grace 5% of the lifetime but at least
    one day, so a client that looks once a day has had its turn; critical at 7 days or 1/6 of
    the lifetime, whichever is shorter.
    """
    def pick(name: str, default: float) -> float:
        for source in (endpoint, policy):
            if getattr(source, name) is not None:
                return getattr(source, name)
        return default

    renew = pick("renew_at_fraction", 1 / 2 if lifetime_days < 10 else 2 / 3)
    grace = pick("grace_fraction", min(max(0.05, 1 / lifetime_days), (1 - renew) / 2))
    return renew, grace, pick("critical_days", min(7.0, lifetime_days / 6))


def _days(n: float) -> str:
    return f"{n:.1f}".removesuffix(".0")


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


def _comparable(name: str) -> str:
    """One spelling per name: compressed IP address, or lower-case ASCII (punycode) without trailing dot."""
    name = name.removesuffix(".")
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        pass
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return name.lower()


def hostname_matches(hostname: str, names: list) -> bool:
    """Only used to explain a failed verification: whether a name is valid is decided by OpenSSL."""
    hostname = _comparable(hostname)
    for name in map(_comparable, names):
        if name == hostname:
            return True
        if name.startswith("*.") and "." in hostname:
            if hostname.split(".", 1)[1] == name[2:]:
                return True
    return False


def evaluate(cert: dict, endpoint: Endpoint, policy: Policy, now: Optional[_dt.datetime] = None,
             verify_error: Optional[str] = None) -> Result:
    """Apply status rules to a decoded certificate dict (ssl.getpeercert() format).

    Without a verify_error, OpenSSL has verified the chain and the name, and that is not second-guessed here.
    """
    now = now or _dt.datetime.now(_dt.timezone.utc)
    nb = _parse_cert_time(cert["notBefore"])
    na = _parse_cert_time(cert["notAfter"])
    lifetime = (na - nb).total_seconds()
    elapsed = (now - nb).total_seconds()
    frac = elapsed / lifetime if lifetime > 0 else 1.0
    remaining_days = (na - now).total_seconds() / 86400.0
    lifetime_days = lifetime / 86400.0
    renew_frac, grace, crit_days = thresholds(max(lifetime_days, 1e-6), endpoint, policy)
    sans = _sans(cert)

    def mk(status: str, detail: str) -> Result:
        return Result(
            endpoint=endpoint.label, status=status, severity=SEVERITY_LABEL[SEVERITY[status]],
            detail=detail, issuer=_name_to_str(cert.get("issuer")), subject=_name_to_str(cert.get("subject")),
            sans=sans, not_before=nb.isoformat(), not_after=na.isoformat(),
            lifetime_days=round(lifetime_days, 2), days_remaining=round(remaining_days, 2),
            elapsed_fraction=round(frac, 4),
        )

    if remaining_days <= 0:
        return mk(EXPIRED, f"expired {abs(remaining_days):.1f} days ago")
    if verify_error == "hostname" or (verify_error and sans and not hostname_matches(endpoint.sni, sans)):
        return mk(HOSTNAME_MISMATCH, f"{endpoint.sni} not in SANs {sans}")
    if verify_error:
        return mk(HANDSHAKE_ERROR, f"certificate verification failed: {verify_error}")
    if remaining_days < crit_days:
        return mk(EXPIRING_CRITICAL, f"{_days(remaining_days)} days left (< {_days(crit_days)})")
    if frac >= renew_frac + grace:
        advice = ("renewal automation has likely failed, or the new cert was not reloaded"
                  if lifetime_days <= AUTOMATED_MAX_DAYS else
                  "renew it now if renewal is manual, otherwise check the automation")
        return mk(RENEWAL_OVERDUE, f"{frac:.0%} of {_days(lifetime_days)}-day lifetime elapsed "
                                   f"(renewal due at {renew_frac:.0%} + {grace:.0%} grace); {advice}")
    if endpoint.expected_min_issued_after:
        min_issued = _parse_iso(endpoint.expected_min_issued_after)
        if nb < min_issued:
            return mk(ISSUED_TOO_EARLY,
                      f"served cert issued {nb.date()} before expected {min_issued.date()}; "
                      "new cert may not be deployed/reloaded")
    note = "; due for renewal, within grace" if frac >= renew_frac else ""
    return mk(OK, f"{_days(remaining_days)} days left, {frac:.0%} of lifetime elapsed{note}")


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


def resolve(endpoint: Endpoint) -> list:
    """Return every distinct address of the host as (family, sockaddr), in the order the system prefers."""
    found = socket.getaddrinfo(endpoint.host, endpoint.port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys((family, sockaddr) for family, _, _, _, sockaddr in found))


def _peer_cert(endpoint: Endpoint, address: tuple, ctx: ssl.SSLContext, deadline: float, der: bool):
    family, sockaddr = address
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(max(deadline - time.monotonic(), 0.001))
        sock.connect(sockaddr)
        sock.settimeout(max(deadline - time.monotonic(), 0.001))
        with ctx.wrap_socket(sock, server_hostname=endpoint.sni) as tls:
            return tls.getpeercert(der)


def fetch_cert(endpoint: Endpoint, timeout: float, address: tuple) -> tuple[dict, Optional[str]]:
    """Return (cert_dict, verify_error) within `timeout` seconds. verify_error is None, 'hostname', or a message."""
    deadline = time.monotonic() + timeout
    try:
        return _peer_cert(endpoint, address, ssl.create_default_context(), deadline, der=False), None
    except ssl.SSLCertVerificationError as e:
        failed = e
    # Re-fetch without verification so we can still report dates/issuer.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        der = _peer_cert(endpoint, address, ctx, deadline, der=True)
    except OSError:
        raise failed from None  # an untrusted certificate must not turn into "no answer"
    # 62 and 64: X509_V_ERR_HOSTNAME_MISMATCH and X509_V_ERR_IP_ADDRESS_MISMATCH
    return _decode_der(der), "hostname" if failed.verify_code in (62, 64) else (failed.verify_message or str(failed))


def _transient(outcome: Any) -> bool:
    """Refused, reset, timeout, DNS and dropped handshakes may be transient; TLS alerts are not."""
    return isinstance(outcome, OSError) and (
        not isinstance(outcome, ssl.SSLError) or isinstance(outcome, (ssl.SSLEOFError, ssl.SSLCertVerificationError)))


def _no_route(outcome: Any) -> bool:
    return isinstance(outcome, OSError) and outcome.errno in NO_ROUTE_ERRNOS


def _no_answer(outcome: Any) -> bool:
    """No connection, or silence. A TLS error or a reset comes from a server, so it counts as an answer."""
    return isinstance(outcome, OSError) and not isinstance(outcome, (ssl.SSLError, ConnectionResetError))


def _outcome(call, *args) -> Any:
    try:
        return call(*args)
    except Exception as e:  # noqa: BLE001 - any network/TLS failure is reported
        return e


def _fetch_all(endpoint: Endpoint, timeout: float, fetcher) -> dict:
    """Return {address: (outcome, attempts)}; an outcome is (cert, verify_error) or an exception.

    All addresses are tried at the same time, and up to 3 times, so the number of addresses does not add up.
    """
    todo = [None] if fetcher else []
    fetch = (lambda address: fetcher(endpoint, timeout)) if fetcher else \
        (lambda address: fetch_cert(endpoint, timeout, address))
    done: dict = {}
    for attempt, delay in enumerate((*RETRY_DELAYS, None), start=1):
        if not todo:
            found = _outcome(resolve, endpoint)
            todo = found if isinstance(found, list) else []
            done = {} if todo else {None: (found, attempt)}
        if todo:
            with ThreadPoolExecutor(max_workers=len(todo)) as ex:
                outcomes = list(ex.map(lambda address: _outcome(fetch, address), todo))
            for address, outcome in zip(todo, outcomes):
                before = done.get(address, (outcome,))[0]
                # Silence in a retry does not undo an earlier answer such as an untrusted certificate.
                done[address] = (before if _no_answer(outcome) and not _no_answer(before) else outcome, attempt)
        answered = any(not _no_answer(outcome) for outcome, _ in done.values())
        retry = [address for address, (outcome, _) in done.items()
                 if _transient(outcome) and not (answered and _no_route(outcome))]
        if not retry or delay is None:
            break
        todo = retry if todo else []
        time.sleep(delay)
    return done


def _judge(endpoint: Endpoint, policy: Policy, outcome: Any, attempts: int, now: _dt.datetime) -> Result:
    if isinstance(outcome, Exception):
        tries = f" (after {attempts} attempts)" if attempts > 1 else ""
        detail = f"{type(outcome).__name__}: {outcome}{tries}"
    else:
        try:
            return evaluate(outcome[0], endpoint, policy, now=now, verify_error=outcome[1])
        except Exception as e:  # noqa: BLE001
            detail = f"could not parse certificate: {e}"
    return Result(endpoint=endpoint.label, status=HANDSHAKE_ERROR, severity="critical", detail=detail)


def check_endpoint(endpoint: Endpoint, policy: Policy, fetcher=None, now=None) -> Result:
    """Check every address of the host and report the worst result.

    Addresses without an answer do not change the status while another address answers: they are named in
    the detail, or left out of it when this machine has no route to any address of that family (no IPv6).
    ``fetcher(endpoint, timeout)`` replaces the name lookup and the connections.
    """
    now = now or _dt.datetime.now(_dt.timezone.utc)
    done = _fetch_all(endpoint, policy.timeout, fetcher)
    results = {address: _judge(endpoint, policy, outcome, attempts, now)
               for address, (outcome, attempts) in done.items()}
    if None in results:  # no address: the name lookup failed, or a fetcher was given
        return results[None]

    routed = {family for (family, _), (outcome, _) in done.items() if not _no_route(outcome)}
    skipped = [a for a in done if routed and a[0] not in routed]
    silent = [a for a, (outcome, _) in done.items() if _no_answer(outcome) and a not in skipped]
    judged = [a for a in done if a not in skipped and a not in silent]
    if not judged:
        judged, silent = silent, []
    worst = min((results[a] for a in judged), key=lambda r: (
        PRECEDENCE.index(r.status), float("inf") if r.days_remaining is None else r.days_remaining))

    notes = [worst.detail]
    if worst.status != OK:
        same = [a for a in judged if (results[a].status, results[a].detail) == (worst.status, worst.detail)]
        if len(same) < len(judged):
            notes = [f"{', '.join(a[1][0] for a in same)}: {worst.detail}"]
            notes += [f"also {a[1][0]}: {results[a].status}" for a in judged
                      if a not in same and results[a].status != OK]
    notes += [f"no answer from {a[1][0]}: {results[a].detail}" for a in silent]
    states = {**dict.fromkeys(silent, NO_ANSWER), **dict.fromkeys(skipped, NO_ROUTE)}
    worst = replace(worst, detail="; ".join(notes))
    worst.addresses = [{"address": a[1][0], "status": states.get(a, r.status), "detail": r.detail}
                       for a, r in results.items()]
    return worst


def exit_code(results: list) -> int:
    return max((SEVERITY.get(r.status, 2) for r in results), default=0)
