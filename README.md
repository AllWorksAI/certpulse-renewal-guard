# CertPulse Renewal Guard

**Catch silent TLS/ACME renewal failures — not just expiry countdowns.**

`certpulse` checks the certificate each endpoint is *actually serving* and tells you when it is
past its renewal point, which almost always means your renewal automation (certbot, acme.sh,
cert-manager, Caddy, a load balancer's managed cert, a forgotten reload…) failed silently.

## Why this matters now

- **Certificates are getting much shorter.** CA/Browser Forum ballot SC-081 reduces the maximum
  public TLS certificate validity to **200 days (Mar 2026)**, **100 days (Mar 2027)** and
  **47 days (Mar 2029)**.
- **Let's Encrypt ended expiry notification emails** — nobody tells you any more when a renewal
  did not happen.
- **"30 days left" alerts turn into noise.** With a 47-day cert, "< 30 days" is true for most of the
  cert's life; with 90-day ACME certs it fires on every healthy cycle. Teams mute it, and then the
  one real failure gets through.

The useful signal is not "how many days are left" but **"should this cert have been renewed
already?"** ACME clients renew at roughly 2/3 of lifetime. If the served cert is past that point,
renewal is overdue *while you still have time to fix it*.

## Status rules

| Status | Severity | Meaning |
|---|---|---|
| `OK` | ok | Within normal lifetime window |
| `RENEWAL_OVERDUE` | warning | ≥ `renew_at_fraction` (default 2/3) of lifetime elapsed → automation likely failed |
| `ISSUED_BEFORE_EXPECTED` | warning | Served cert issued before `expected_min_issued_after` → new cert not deployed/reloaded |
| `EXPIRING_CRITICAL` | critical | Fewer than `critical_days` (default 7) remain |
| `EXPIRED` | critical | Past `notAfter` |
| `HOSTNAME_MISMATCH` | critical | SNI hostname not covered by the cert's SANs |
| `HANDSHAKE_ERROR` | critical | Connection/TLS failure or untrusted chain |

Exit code: **0** ok · **1** warning · **2** critical.

## Quick start

```bash
pip install .            # Python 3.10+, no runtime dependencies
certpulse check --host example.com --host api.example.com:8443
certpulse check --config examples/certpulse.yml --json
certpulse check --config certpulse.yml --markdown > report.md   # GitHub issue body
```

```
SEV   ENDPOINT          STATUS           DAYS LEFT  ELAPSED  DETAIL
OK    example.com       OK               68.0       25%      68 days left, 25% of lifetime elapsed
WARN  api.example.com   RENEWAL_OVERDUE  27.9       69%      69% of 90-day lifetime elapsed (renew_at 67%); renewal automation has likely failed
```

## Config schema

YAML (a built-in subset parser is used; PyYAML is used if installed) or JSON:

```yaml
renew_at_fraction: 0.6667   # global, 0..1
critical_days: 7            # global
timeout: 10                 # seconds per endpoint
endpoints:
  - example.com                     # host, port 443
  - internal.example.com:8443       # host:port
  - host: api.example.com
    port: 443
    server_name: api.example.com    # optional SNI override
    renew_at_fraction: 0.5          # optional per-endpoint override
    critical_days: 14               # optional per-endpoint override
    expected_min_issued_after: 2026-12-01   # optional ISO date
```

CLI flags `--renew-at-fraction`, `--critical-days`, `--timeout` override config globals.

## GitHub Action

```yaml
- uses: AllWorksAI/certpulse-renewal-guard@v0.2.0
  with:
    config: certpulse.yml          # and/or
    hosts: "example.com, api.example.com:8443"
    fail-on: warning               # warning | critical | never
    license: ${{ secrets.CERTPULSE_LICENSE }}   # optional, Pro
    webhook: ${{ secrets.SLACK_WEBHOOK_URL }}   # optional, Pro
```

The markdown report is written to the job summary (`$GITHUB_STEP_SUMMARY`); outputs are
`exit-code` and `report` (path to the markdown file).

### Example: daily scheduled check that opens/updates an issue

```yaml
name: "CertPulse renewal check"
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
        uses: AllWorksAI/certpulse-renewal-guard@v0.2.0
        with:
          config: certpulse.yml
          fail-on: never
      - name: Open or update issue on failure
        if: steps.cp.outputs.exit-code != '0'
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          title="CertPulse: TLS renewal problem detected"
          num=$(gh issue list --state open --search "in:title \"$title\"" --json number -q '.[0].number')
          if [ -n "$num" ]; then
            gh issue comment "$num" --body-file "${{ steps.cp.outputs.report }}"
          else
            gh issue create --title "$title" --body-file "${{ steps.cp.outputs.report }}"
          fi
      - name: Fail the run
        if: steps.cp.outputs.exit-code != '0'
        run: exit ${{ steps.cp.outputs.exit-code }}
```

## Free vs Pro

| | Free (MIT) | Pro (pilot) |
|---|---|---|
| All status rules, table/JSON/markdown, GitHub Action | ✅ | ✅ |
| Endpoints per run | 10 | Unlimited |
| `--webhook` (JSON POST, Slack-compatible `text`) | — | ✅ |
| Priority fixes | — | ✅ |

**Pricing: Pro $49/yr, Team $149/yr — currently a pilot; contact via
[allworksai.com](https://allworksai.com).** There is no self-serve checkout yet; licenses are
issued manually.

When more than 10 endpoints are configured on the free tier, the first 10 are checked, the rest
are listed as skipped, and the run exits with at least `1` so endpoints are never silently ignored.

### License scheme (v1 — Ed25519)

A license is a JSON file (`--license path`, or `CERTPULSE_LICENSE` = path or raw JSON):

```json
{"customer": "Acme", "plan": "pro", "expires": "2027-12-31", "endpoints": 0, "signature": "ed25519:…"}
```

Licenses are signed offline by AllWorksAI with an Ed25519 private key that is never in this
repository. The action bundles only the public key and verifies with a dependency-free RFC 8032
implementation (`certpulse/_ed25519.py`, tested against the RFC vectors), so license files cannot
be forged or edited. The core stays MIT — this proves issuance, it is not DRM. An invalid or
expired license falls back to free mode with a warning; it never breaks checks.

## Development

```bash
python3 -m unittest discover -s tests -v     # or: pytest
CERTPULSE_NETWORK_TESTS=1 python3 -m unittest discover -s tests   # opt-in real-network tests
python3 -m pip wheel . --no-deps -w dist     # build a wheel
```

## Limitations (v0.2.0)

- Checks the leaf certificate only (no chain/OCSP/CT inspection yet).
- For certificates that fail verification, decoding uses CPython's internal
  `ssl._ssl._test_decode_cert`; if a future Python removes it, such endpoints report `HANDSHAKE_ERROR`.
- No STARTTLS protocols (SMTP/IMAP) yet — direct TLS ports only.

## License

Core: MIT (see `LICENSE`).
