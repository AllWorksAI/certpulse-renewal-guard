"""certpulse command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from . import __version__
from .config import config_to_objects, load_config, validate
from .core import (NOT_CHECKED, RENEWAL_OVERDUE, SEVERITY_LABEL, ConfigError, Policy, Result, check_endpoint, exit_code,
                   parse_endpoint)
from .license import FREE_ENDPOINT_LIMIT, LicenseError, load_license

EXIT_ERROR = 3  # config, usage, license-command or internal error: 0/1/2 describe certificates only
ICON = {"ok": "OK  ", "warning": "WARN", "critical": "CRIT"}


def apply_limit(endpoints: list, lic) -> tuple[list, list]:
    limit = FREE_ENDPOINT_LIMIT if lic is None else lic.endpoint_limit
    if limit is None or len(endpoints) <= limit:
        return endpoints, []
    return endpoints[:limit], endpoints[limit:]


def not_checked(endpoints: list) -> list:
    return [Result(endpoint=e.label, status=NOT_CHECKED, severity="critical",
                   detail="over the endpoint limit of this plan; certificate state unknown") for e in endpoints]


def render_table(results: list) -> str:
    rows = [("SEV", "ENDPOINT", "STATUS", "DAYS LEFT", "ELAPSED", "DETAIL")]
    for r in results:
        rows.append((ICON[r.severity], r.endpoint, r.status,
                     "-" if r.days_remaining is None else f"{r.days_remaining:.1f}",
                     "-" if r.elapsed_fraction is None else f"{r.elapsed_fraction:.0%}", r.detail))
    widths = [max(len(str(row[i])) for row in rows) for i in range(5)]
    return "\n".join("  ".join(str(c).ljust(widths[i]) if i < 5 else str(c) for i, c in enumerate(row))
                     for row in rows)


def render_markdown(results: list, skipped: list, notices: list = ()) -> str:
    results = results + not_checked(skipped)
    worst = SEVERITY_LABEL[exit_code(results)]
    lines = [f"## CertPulse Renewal Guard — overall: **{worst.upper()}**", "",
             "| Sev | Endpoint | Status | Days left | Lifetime elapsed | Issuer | Detail |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append("| {} | `{}` | {} | {} | {} | {} | {} |".format(
            ICON[r.severity].strip(), r.endpoint, r.status,
            "-" if r.days_remaining is None else f"{r.days_remaining:.1f}",
            "-" if r.elapsed_fraction is None else f"{r.elapsed_fraction:.0%}",
            (r.issuer or "-").replace("|", "/"), r.detail.replace("|", "/")))
    if skipped:
        lines += ["", f"> **{len(skipped)} endpoint(s) were NOT checked** because they are over the endpoint limit."]
    lines += [f"\n> **Notice:** {n}" for n in notices]
    if any(r.status == RENEWAL_OVERDUE for r in results):
        lines += ["", "_RENEWAL_OVERDUE = the served cert is past its renewal point plus a grace period, "
                  "so the expected renewal has not reached this endpoint._"]
    return "\n".join(lines)


def send_webhook(url: str, results: list, skipped: list, timeout: float = 10.0) -> None:
    bad = [r for r in results + not_checked(skipped) if r.severity != "ok"]
    text = (f"CertPulse: {len(bad)} of {len(results) + len(skipped)} endpoint(s) need attention\n" +
            "\n".join(f"• {r.endpoint}: {r.status} — {r.detail}" for r in bad)) if bad else \
        f"CertPulse: all {len(results)} endpoint(s) OK"
    body = json.dumps({"text": text, "results": [r.to_dict() for r in results],
                       "skipped": [e.label for e in skipped]}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - user-provided URL
        resp.read()


class Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse would exit 2, which means "critical" here
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    p = Parser(prog="certpulse", description="Detect silent TLS/ACME renewal failures.")
    p.add_argument("--version", action="version", version=f"certpulse {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check endpoints")
    c.add_argument("--config", help="certpulse.yml or .json")
    c.add_argument("--host", action="append", default=[], help="host[:port], repeatable")
    c.add_argument("--renew-at-fraction", type=float, help="default 2/3 of the lifetime, 1/2 for lifetimes under 10 days")
    c.add_argument("--grace-fraction", type=float, help="default 0.05 of the lifetime, at least one day")
    c.add_argument("--critical-days", type=float, help="default 7, or 1/6 of the lifetime if shorter")
    c.add_argument("--timeout", type=float, help="seconds per attempt to fetch a certificate, default 10")
    fmt = c.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--markdown", action="store_true")
    c.add_argument("--license", help="license file path or raw JSON (or $CERTPULSE_LICENSE)")
    c.add_argument("--webhook", help="POST JSON results when there is a problem (Slack-compatible 'text'); Pro only")
    c.add_argument("--webhook-always", action="store_true", help="also post when everything is OK")
    lic = sub.add_parser("license", help="verify a license; exit 0 if valid, 3 if not")
    lic.add_argument("--license", help="license file path or raw JSON (or $CERTPULSE_LICENSE)")
    lic.add_argument("--json", action="store_true")
    return p


def run_check(args, fetcher=None, out=sys.stdout, err=sys.stderr) -> int:
    policy, endpoints = Policy(), []
    if args.config:
        policy, endpoints = config_to_objects(load_config(args.config))
    endpoints += [parse_endpoint(h) for h in args.host]
    if args.renew_at_fraction is not None:
        policy.renew_at_fraction = args.renew_at_fraction
    if args.grace_fraction is not None:
        policy.grace_fraction = args.grace_fraction
    if args.critical_days is not None:
        policy.critical_days = args.critical_days
    if args.timeout is not None:
        policy.timeout = args.timeout
    if not endpoints:
        raise ConfigError("no endpoints (use --config or --host)")
    validate(policy, endpoints)
    notices = []

    def notice(text: str) -> None:  # also shown in the markdown report
        notices.append(text)
        print(f"certpulse: {text}", file=err)

    try:
        lic = load_license(args.license)
    except LicenseError as e:
        notice(f"license rejected ({e}); running in free mode")
        lic = None
    webhook = args.webhook if lic and lic.is_pro else None
    if args.webhook and not webhook:
        notice("--webhook requires a Pro license; nothing was posted")
    to_check, skipped = apply_limit(endpoints, lic)
    if skipped:
        plan = f"{lic.plan} license" if lic and lic.is_pro else "free tier"
        print(f"certpulse: {plan} checks {len(to_check)} endpoints; {len(skipped)} NOT checked", file=err)
    kwargs = {"fetcher": fetcher} if fetcher else {}
    with ThreadPoolExecutor(max_workers=min(16, len(to_check))) as ex:
        results = list(ex.map(lambda e: check_endpoint(e, policy, **kwargs), to_check))
    code = exit_code(results + not_checked(skipped))
    if webhook and (code or args.webhook_always):
        try:
            send_webhook(webhook, results, skipped, timeout=policy.timeout)
        except Exception as e:  # noqa: BLE001
            # Only the error type: the message may contain the (secret) URL.
            what = f"HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else type(e).__name__
            notice(f"webhook delivery failed ({what})")
    if args.json:
        out.write(json.dumps({"version": __version__, "exit_code": code,
                              "results": [r.to_dict() for r in results],
                              "skipped": [e.label for e in skipped]}, indent=2) + "\n")
    elif args.markdown:
        out.write(render_markdown(results, skipped, notices) + "\n")
    else:
        out.write(render_table(results + not_checked(skipped)) + "\n")
    return code


def run_license(args) -> int:
    try:
        lic = load_license(args.license)
        if lic is None:
            raise LicenseError("no license given (use --license or $CERTPULSE_LICENSE)")
    except LicenseError as e:
        print(json.dumps({"valid": False, "reason": str(e)}) if args.json else f"license not valid: {e}")
        return EXIT_ERROR
    limit = lic.endpoint_limit  # None = unlimited
    print(json.dumps({"valid": True, "plan": lic.plan, "expires": lic.expires, "endpoint_limit": limit}) if args.json
          else f"license valid: plan {lic.plan}, expires {lic.expires}, endpoints {limit or 'unlimited'}")
    return 0


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_license(args) if args.cmd == "license" else run_check(args)
    except ConfigError as e:
        print(f"certpulse: config error: {e}", file=sys.stderr)
    except Exception as e:  # noqa: BLE001 - Python would exit 1, which means "warning" here
        print(f"certpulse: internal error: {type(e).__name__}: {e}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
