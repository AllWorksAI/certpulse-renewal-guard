# Monitoring Silent TLS & ACME Renewal Failures After Let's Encrypt Expiry Emails Ended (CA/B Forum SC-081 Guide)

> Canonical web edition: <https://allworksai.com/products/certpulse-renewal-guard/guide> · Release wheel & SHA256SUMS: <https://github.com/AllWorksAI/certpulse-renewal-guard/releases/tag/v0.3.0> · Issue Forms: <https://github.com/AllWorksAI/certpulse-renewal-guard/issues/new/choose>

If you relied on Let's Encrypt expiration emails to notice a broken `certbot`, `acme.sh`, `cert-manager`, Caddy, or reverse-proxy reload job, you need a different signal. Let's Encrypt ended expiration notification emails, and CA/Browser Forum ballot **SC-081** shortens the maximum public TLS certificate lifetime from **200 days (Mar 2026)** to **100 days (Mar 2027)** and **47 days (Mar 2029)**.

This guide explains why fixed "alert when under 30 days remain" checks break down on shorter certificates, and how to detect silent renewal and reload failures in scheduled GitHub Actions using `AllWorksAI/certpulse-renewal-guard@v0.3.0`.

## Why fixed "30 days left" alerts fail with SC-081 lifetimes

Traditional certificate expiry monitors count down days until `notAfter`:

- On a **90-day** certificate renewed at 60 days, a 30-day threshold leaves almost no buffer before the renewal window is missed, or fires during normal operation if renewal is delayed.
- On a **47-day** certificate (SC-081, March 2029), `< 30 days left` is true for most of the certificate's lifetime.
- On a **6-day** `shortlived` certificate (160 hours), any 7-day threshold fires continuously from issuance until expiry.

Noisy alerts get muted. The failure that actually causes an outage is rarely "the certificate will expire someday"; it is **the renewal automation ran (or stopped running) and the server is still serving the old certificate**.

## Check the certificate each endpoint actually serves

ACME clients typically renew at roughly **2/3 of the certificate lifetime** (or 1/2 for lifetimes under 10 days). Instead of asking only "how many days are left?", `certpulse` connects to each host's resolved IPv4 and IPv6 addresses, inspects the leaf certificate actually served over TLS, and computes the fraction of its lifetime already elapsed.

Default scaled thresholds in `v0.3.0`:

| Certificate lifetime | `RENEWAL_OVERDUE` after (renewal point + grace) | `EXPIRING_CRITICAL` below |
|---|---|---|
| 160 hours (Let's Encrypt `shortlived`) | 4.3 days | 1.1 days left |
| 45 days | 32.3 days | 7 days left |
| 90 days | 64.5 days | 7 days left |
| 200 days | 143.3 days | 7 days left |

You can also detect a **forgotten reload** immediately after a certificate rotation by setting `expected_min_issued_after` to an ISO date; any endpoint still serving an older leaf certificate reports `ISSUED_BEFORE_EXPECTED`.

## Catching trust errors before renewal warnings

`certpulse` evaluates status rules in priority order so a hard outage is never hidden behind a renewal warning:

1. `NOT_CHECKED` (critical, exit `2`) — endpoint exceeds the free 10-endpoint limit
2. `EXPIRED` (critical, exit `2`) — past `notAfter`
3. `HOSTNAME_MISMATCH` (critical, exit `2`) — certificate SANs do not match the host or `server_name`
4. `HANDSHAKE_ERROR` (critical, exit `2`) — untrusted chain, TLS handshake error, or no answer after 3 attempts
5. `EXPIRING_CRITICAL` (critical, exit `2`) — fewer than `critical_days` remain
6. `RENEWAL_OVERDUE` (warning, exit `1`) — past renewal fraction plus grace and still serving the old certificate
7. `ISSUED_BEFORE_EXPECTED` (warning, exit `1`) — issued before `expected_min_issued_after`
8. `OK` (exit `0`)

Exit code `3` indicates a configuration, usage, or internal error (the check did not run).

## Quick start: CLI and scheduled GitHub Action

Run locally against public or reachable TLS endpoints (Python 3.10+, stdlib only):

```bash
pip install git+https://github.com/AllWorksAI/certpulse-renewal-guard@v0.3.0
certpulse check --host example.com --host api.example.com:8443
certpulse check --config certpulse.yml --markdown > report.md
```

Example `certpulse.yml`:

```yaml
timeout: 10
endpoints:
  - example.com
  - host: api.example.com
    port: 443
    expected_min_issued_after: 2026-12-01
```

Scheduled GitHub Action workflow (note: keep a descriptive workflow `name:` and pin the release tag):

```yaml
name: "TLS Renewal Check"
on:
  schedule: [{cron: "17 6 * * *"}]
  workflow_dispatch:
permissions:
  contents: read
  issues: write
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: cp
        uses: AllWorksAI/certpulse-renewal-guard@v0.3.0
        with:
          config: certpulse.yml
          fail-on: never
      - name: Fail the run on warning, critical, or error
        if: steps.cp.outputs.exit-code != '0'
        run: exit ${{ steps.cp.outputs.exit-code }}
```

Note on GitHub Actions reliability: GitHub disables scheduled workflows in public repositories after 60 days without commits and may delay or drop cron triggers under load. Pair scheduled runs with a heartbeat ping or run `certpulse` from cron on a host you maintain.

## Multi-address hosts (round-robin DNS / load balancers)

When a hostname resolves to multiple IPv4/IPv6 addresses, `certpulse` checks every address and reports the worst status for that host (while counting the host as a single endpoint). That catches partial-fleet reload failures where one node still serves an old certificate. Addresses belonging to a family with no route from the runner (such as IPv6 on runners without IPv6) are recorded as `NO_ROUTE` and ignored while another address answers.

## Scope and limitations

- Checks **reachable direct TLS endpoints** from wherever the CLI or runner executes (no STARTTLS for SMTP/IMAP yet).
- **Elapsed-lifetime fraction is a heuristic** on the actually served certificate, not proof of an ACME client or CA log failure. Long-lived certificates renewed manually on a fixed later schedule should override `renew_at_fraction`.
- When a TLS handshake fails completely, x509 dates cannot be read normally; `certpulse` reports `HANDSHAKE_ERROR` directly (for untrusted chains, decoding uses CPython's internal `ssl._ssl._test_decode_cert` when available).
- Checks the leaf certificate only (no full chain/OCSP/CT inspection yet).
- **Zero telemetry**: no usage data or endpoint lists are sent to AllWorksAI.

## Free and Pro features, pricing and feedback

- **Free (MIT)**: up to **10 endpoints** per run, all status rules, table/JSON/Markdown output, and the composite GitHub Action.
- **Pro** adds unlimited endpoints and webhook delivery (JSON POST with Slack-compatible `text`). It's available now through [Polar instant checkout](https://allworksai.com/products/certpulse-renewal-guard/) for a one-time payment of **49.00 USD ($49) for 365 days**. Your Ed25519-signed offline licence is delivered automatically after checkout. Purchases come with a 14-day refund guarantee.

To report a false positive, request a workflow feature, or ask about Pro, use the repository's [Issue Forms](https://github.com/AllWorksAI/certpulse-renewal-guard/issues/new/choose) or email `content@allworksai.com`.
