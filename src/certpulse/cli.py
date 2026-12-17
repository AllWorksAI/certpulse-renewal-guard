"""certpulse command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from . import __version__
from .config import config_to_objects, load_config
from .core import Policy, check_endpoint, exit_code, parse_endpoint, SEVERITY_LABEL
from .license import FREE_ENDPOINT_LIMIT, LicenseError, load_license

ICON = {"ok": "OK  ", "warning": "WARN", "critical": "CRIT"}


def apply_limit(endpoints: list, lic) -> tuple[list, list]:
    limit = FREE_ENDPOINT_LIMIT if lic is None else lic.endpoint_limit
    if limit is None or len(endpoints) <= limit:
        return endpoints, []
    return endpoints[:limit], endpoints[limit:]


def render_table(results: list) -> str:
    rows = [("SEV", "ENDPOINT", "STATUS", "DAYS LEFT", "ELAPSED", "DETAIL")]
    for r in results:
        rows.append((ICON[r.severity], r.endpoint, r.status,
                     "-" if r.days_remaining is None else f"{r.days_remaining:.1f}",
                     "-" if r.elapsed_fraction is None else f"{r.elapsed_fraction:.0%}", r.detail))
    widths = [max(len(str(row[i])) for row in rows) for i in range(5)]
    return "\n".join("  ".join(str(c).ljust(widths[i]) if i < 5 else str(c) for i, c in enumerate(row))
                     for row in rows)


def render_markdown(results: list, skipped: list) -> str:
    worst = SEVERITY_LABEL[exit_code(results)] if results else "ok"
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
        lines += ["", f"> **{len(skipped)} endpoint(s) not checked** — free tier limit is "
                  f"{FREE_ENDPOINT_LIMIT}. Skipped: " + ", ".join(f"`{e.label}`" for e in skipped)]
    lines += ["", "_RENEWAL_OVERDUE = cert is past its renewal point (default 2/3 of lifetime) — "
              "your ACME/renewal automation probably failed silently._"]
    return "\n".join(lines)


def send_webhook(url: str, results: list, skipped: list, timeout: float = 10.0) -> None:
    bad = [r for r in results if r.severity != "ok"]
    text = (f"CertPulse: {len(bad)} of {len(results)} endpoint(s) need attention\n" +
            "\n".join(f"• {r.endpoint}: {r.status} — {r.detail}" for r in bad)) if bad else \
        f"CertPulse: all {len(results)} endpoint(s) OK"
    body = json.dumps({"text": text, "results": [r.to_dict() for r in results],
                       "skipped": [e.label for e in skipped]}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - user-provided URL
        resp.read()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="certpulse", description="Detect silent TLS/ACME renewal failures.")
    p.add_argument("--version", action="version", version=f"certpulse {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check endpoints")
    c.add_argument("--config", help="certpulse.yml or .json")
    c.add_argument("--host", action="append", default=[], help="host[:port], repeatable")
    c.add_argument("--renew-at-fraction", type=float, help="default 0.6667")
    c.add_argument("--critical-days", type=float, help="default 7")
    c.add_argument("--timeout", type=float, help="seconds, default 10")
    fmt = c.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--markdown", action="store_true")
    c.add_argument("--license", help="license file path or raw JSON (or $CERTPULSE_LICENSE)")
    c.add_argument("--webhook", help="POST JSON results (Slack-compatible 'text'); Pro only")
    return p


def run_check(args, fetcher=None, out=sys.stdout, err=sys.stderr) -> int:
    policy, endpoints = Policy(), []
    if args.config:
        policy, endpoints = config_to_objects(load_config(args.config))
    endpoints += [parse_endpoint(h) for h in args.host]
    if args.renew_at_fraction is not None:
        policy.renew_at_fraction = args.renew_at_fraction
    if args.critical_days is not None:
        policy.critical_days = args.critical_days
    if args.timeout is not None:
        policy.timeout = args.timeout
    if not endpoints:
        print("certpulse: no endpoints (use --config or --host)", file=err)
        return 2
    try:
        lic = load_license(args.license)
    except (LicenseError, OSError) as e:
        print(f"certpulse: license rejected ({e}); running in free mode", file=err)
        lic = None
    if args.webhook and not (lic and lic.is_pro):
        print("certpulse: --webhook requires a Pro license; skipping webhook", file=err)
    to_check, skipped = apply_limit(endpoints, lic)
    if skipped:
        print(f"certpulse: free tier checks {FREE_ENDPOINT_LIMIT} endpoints; {len(skipped)} skipped "
              "(Pro pilot: unlimited — see allworksai.com)", file=err)
    kwargs = {"fetcher": fetcher} if fetcher else {}
    with ThreadPoolExecutor(max_workers=min(16, len(to_check))) as ex:
        results = list(ex.map(lambda e: check_endpoint(e, policy, **kwargs), to_check))
    code = exit_code(results)
    if skipped:
        code = max(code, 1)  # never silently pass when endpoints were not checked
    if args.json:
        out.write(json.dumps({"version": __version__, "exit_code": code,
                              "results": [r.to_dict() for r in results],
                              "skipped": [e.label for e in skipped]}, indent=2) + "\n")
    elif args.markdown:
        out.write(render_markdown(results, skipped) + "\n")
    else:
        out.write(render_table(results) + "\n")
    if args.webhook and lic and lic.is_pro:
        try:
            send_webhook(args.webhook, results, skipped, timeout=policy.timeout)
        except Exception as e:  # noqa: BLE001
            print(f"certpulse: webhook failed: {e}", file=err)
    return code


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "check":
        return run_check(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
