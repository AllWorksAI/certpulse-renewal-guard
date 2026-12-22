# CertPulse Renewal Guard

**Catch silent TLS/ACME renewal failures — not just expiry countdowns.**

`certpulse` checks the certificate each endpoint is *actually serving* and tells you when it is
past its renewal point plus a grace period. For ACME certificates that usually means the renewal
automation (certbot, acme.sh, cert-manager, Caddy, a forgotten reload…) failed silently.

## Why this matters now

- **Certificates are getting much shorter.** CA/Browser Forum ballot SC-081 reduces the maximum
  public TLS certificate validity to **200 days (Mar 2026)**, **100 days (Mar 2027)** and
  **47 days (Mar 2029)**.
- **Let's Encrypt ended expiry notification emails** — nobody tells you any more when a renewal
  did not happen.
- **"30 days left" alerts turn into noise.** With a 47-day cert, "< 30 days" is true for most of the
  cert's life, and with a 6-day cert any fixed threshold of a week is always true. Alerts like that
  get muted, and then the one real failure gets through.

The useful signal is not "how many days are left" but **"should this cert have been renewed
already?"** ACME clients commonly renew at about 2/3 of the lifetime. If the served cert is well past
that point, renewal is overdue *while you still have time to fix it*.

## Status rules

The first matching row wins, so a trust problem is never hidden behind a renewal warning.

| Status | Severity | Meaning |
|---|---|---|
| `NOT_CHECKED` | critical | Over the endpoint limit of your plan; the certificate state is unknown |
| `EXPIRED` | critical | Past `notAfter` |
| `HOSTNAME_MISMATCH` | critical | The certificate is not valid for the host name (or `server_name`) |
| `HANDSHAKE_ERROR` | critical | Untrusted chain, or connection/TLS failure (connection failures are tried 3 times) |
| `EXPIRING_CRITICAL` | critical | Fewer than `critical_days` remain |
| `RENEWAL_OVERDUE` | warning | Renewal point plus grace has passed and the old cert is still served |
| `ISSUED_BEFORE_EXPECTED` | warning | Served cert issued before `expected_min_issued_after` → new cert not deployed/reloaded |
| `OK` | ok | None of the above |

Default thresholds scale with the certificate's lifetime:

| Setting | Default |
|---|---|
| `renew_at_fraction` | 2/3 of the lifetime; 1/2 for lifetimes under 10 days |
| `grace_fraction` | 5% of the lifetime, but at least one day (at most half of what is left after the renewal point) |
| `critical_days` | 7 days, or 1/6 of the lifetime if that is shorter (lifetimes under 42 days) |

| Certificate | `RENEWAL_OVERDUE` after | `EXPIRING_CRITICAL` below |
|---|---|---|
| 160 hours (Let's Encrypt `shortlived`) | 4.3 days | 1.1 days left |
| 45 days | 32.3 days | 7 days left |
| 90 days | 64.5 days | 7 days left |
| 200 days | 143.3 days | 7 days left |

A value you set yourself is used exactly as written, for every certificate it applies to.

### Hosts with several addresses

Every address the host name resolves to (IPv4 and IPv6) is checked, so one server that still has the old
certificate is found even if the others were reloaded. The host stays one endpoint in the report and for
the free limit, and shows the worst result: the first matching row of the table above, then the fewest days
left. If the addresses differ, `Detail` names the ones with the problem. `--json` lists all of them in
`addresses`.

| While another address answers, an address that... | Result |
|---|---|
| serves a bad certificate, or fails during the TLS handshake | Counts; the worst result wins |
| refuses the connection or times out | Status and exit code stay those of the certificates found; `Detail` says `no answer from <address>` (`NO_ANSWER` in `--json`) |
| belongs to a family this machine has no route to, such as IPv6 on most CI runners | Ignored (`NO_ROUTE` in `--json`) |

If no address answers, the endpoint is a `HANDSHAKE_ERROR`.

`timeout` limits each attempt to fetch the certificate from one address, including the TLS handshake.
All addresses are tried at the same time, at most 3 times with pauses of 1 and 2 seconds. A host
therefore takes at most 3 x `timeout` + 3 seconds (33 by default), however many addresses it has. The
name lookup comes on top; its time limit is set by the operating system.

### Exit codes

| Code | Meaning |
|---|---|
| **0** | ok |
| **1** | warning |
| **2** | critical, including endpoints that were not checked |
| **3** | the check did not run: config, usage or internal error (also: `certpulse license` found no valid license) |

## Quick start

Zero-git install from the release wheel (checksums in `SHA256SUMS.txt` on the [v0.3.0 release](https://github.com/AllWorksAI/certpulse-renewal-guard/releases/tag/v0.3.0)):

```bash
# Python 3.10+, no runtime dependencies
pip install https://github.com/AllWorksAI/certpulse-renewal-guard/releases/download/v0.3.0/certpulse_renewal_guard-0.3.0-py3-none-any.whl
certpulse check --host example.com
```

Or install from the immutable release tag:

```bash
# Python 3.10+, no runtime dependencies
pip install git+https://github.com/AllWorksAI/certpulse-renewal-guard@v0.3.0
certpulse check --host example.com --host api.example.com:8443
certpulse check --config certpulse.yml --json
certpulse check --config certpulse.yml --markdown > report.md   # GitHub issue body
```

### Sample report

Real output of `certpulse check --markdown` against public hosts on 2026-12-17
(also in [`examples/sample-report.md`](examples/sample-report.md)):

**CertPulse Renewal Guard — overall: CRITICAL**

| Sev | Endpoint | Status | Days left | Lifetime elapsed | Issuer | Detail |
|---|---|---|---|---|---|---|
| OK | `example.com` | OK | 67.7 | 25% | O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3 | 67.7 days left, 25% of lifetime elapsed |
| OK | `github.com` | OK | 41.7 | 54% | O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36 | 41.7 days left, 54% of lifetime elapsed |
| CRIT | `expired.badssl.com` | EXPIRED | -4266.3 | 106757% | O=COMODO CA Limited, CN=COMODO RSA Domain Validation Secure Server CA | expired 4266.3 days ago |
| CRIT | `wrong.host.badssl.com` | HOSTNAME_MISMATCH | 74.6 | 17% | O=Let's Encrypt, CN=YR2 | wrong.host.badssl.com not in SANs ['*.badssl.com', 'badssl.com'] |
| CRIT | `untrusted-root.badssl.com` | HANDSHAKE_ERROR | 728.6 | 0% | O=BadSSL, CN=BadSSL Untrusted Root Certificate Authority | certificate verification failed: self-signed certificate in certificate chain |

## Config schema

JSON, or YAML. Without PyYAML installed a built-in parser reads the subset shown here, plus flow
lists such as `endpoints: [example.com, "api.example.com:8443"]`. Anything it can not represent, an
unknown or repeated setting, or an invalid value (port, date, number, `http://` URL) is a config error
with exit code 3; it is never skipped or guessed.

```yaml
timeout: 10                 # seconds per attempt, see "Hosts with several addresses"
renew_at_fraction: 0.6667   # optional, above 0 and at most 1; default scales, see above
grace_fraction: 0.05        # optional, 0 disables the grace; default scales
critical_days: 7            # optional; default scales
endpoints:
  - example.com                     # host, port 443
  - internal.example.com:8443       # host:port
  - host: api.example.com
    port: 443
    server_name: api.example.com    # optional SNI override
    renew_at_fraction: 0.5          # optional per-endpoint overrides
    grace_fraction: 0.1
    critical_days: 14
    expected_min_issued_after: 2026-12-01   # optional ISO date
```

The CLI flags `--renew-at-fraction`, `--grace-fraction`, `--critical-days` and `--timeout` override the
global settings; per-endpoint settings win over both.

## GitHub Action

```yaml
- uses: AllWorksAI/certpulse-renewal-guard@v0.3.0
  with:
    config: certpulse.yml          # and/or
    hosts: "example.com, api.example.com:8443"
    fail-on: warning               # warning | critical | never
    license: ${{ secrets.CERTPULSE_LICENSE }}   # optional, Pro
    webhook: ${{ secrets.SLACK_WEBHOOK_URL }}   # optional, Pro; posts only when there is a problem
    webhook-always: false          # true: also post when everything is OK
```

| `fail-on` | Step fails on exit code |
|---|---|
| `warning` (default) | 1, 2, 3 |
| `critical` | 2, 3 |
| `never` | 3 |

A check that did not run (exit code 3) fails the step whatever `fail-on` is.

The markdown report is written to the job summary (`$GITHUB_STEP_SUMMARY`); outputs are
`exit-code` and `report` (path to the markdown file, a new one each time the action is used in a job).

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
        uses: AllWorksAI/certpulse-renewal-guard@v0.3.0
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

If the check can not run (exit code 3), the `cp` step itself fails the job and no issue is opened.

### Scheduled workflows can stop silently

GitHub [disables scheduled workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
in a public repository after 60 days without repository activity, and may delay or drop scheduled
runs under load. A monitor that no longer runs sends no alerts, and CertPulse can not detect that
itself. Simple mitigations:

- Keep the workflow in a repository that gets regular commits, or run `certpulse` from cron on a server.
- Add a last step that pings a heartbeat ("dead man's switch") service, which alerts you when the
  ping stops: `- run: curl -fsS "${{ secrets.HEARTBEAT_URL }}"` with `if: always()`.
- If it was disabled, re-enable it in the Actions tab or with `gh workflow enable <file>`.

## Free vs Pro

| Feature | Free (MIT) | Pro ($49 for 365 days) |
|---|---|---|
| CLI and composite GitHub Action | ✅ | ✅ |
| All status rules | ✅ | ✅ |
| Table, JSON and Markdown output | ✅ | ✅ |
| Zero telemetry | ✅ | ✅ |
| Endpoints per run | Up to 10 | Unlimited |
| Webhook delivery (JSON POST with Slack-compatible `text`) via `--webhook` and `--webhook-always` | — | ✅ |

**CertPulse Pro is available now** through [Polar instant checkout](https://allworksai.com/products/certpulse-renewal-guard/).
A one-time payment of **$49 (49.00 USD)** covers 365 days and comes with a **14-day refund guarantee**.
Your Ed25519-signed offline licence is delivered automatically after checkout.

The MIT CLI and composite GitHub Action stay free for up to 10 endpoints per run.
If you list more than 10, the free tier checks the first 10 and marks the rest as
`NOT_CHECKED`. This is critical, so the run exits with `2` and an unchecked endpoint never looks like a success.

The webhook posts when at least one endpoint is not OK. It does not send a "recovered" message,
because CertPulse keeps no state between runs; use `--webhook-always` to get a post on every run. A
failed delivery is noted in the markdown report and on stderr but does not change the exit code.

### License scheme (v1 — Ed25519)

A license is a JSON file (`--license path`, or `CERTPULSE_LICENSE` = path or raw JSON):

```json
{"customer": "Acme", "plan": "pro", "expires": "2027-12-31", "endpoints": 0, "signature": "ed25519:…"}
```

Licenses are signed offline by AllWorksAI with an Ed25519 private key that is never in this
repository. The action bundles only the public key and verifies with a dependency-free RFC 8032
implementation (`certpulse/_ed25519.py`, tested against the RFC vectors), so license files cannot
be forged or edited. Only the plans `pro` and `team` unlock anything; `endpoints: 0` means unlimited.
The core stays MIT — this proves issuance, it is not DRM.

What an offline license can not do: it is **not bound to a machine** (anyone who has the file can use
it, so store it as a secret), and it **can not be revoked remotely** before its `expires` date.

Without a valid license the tool runs in free mode: the webhook is not sent and endpoints over the
free limit become `NOT_CHECKED`. If a license was given but rejected (for example, expired), the
markdown report and stderr say why. To verify a license:

```bash
certpulse license --license license.json --json
# {"valid": true, "plan": "pro", "expires": "2027-12-31", "endpoint_limit": null}    exit 0, null = unlimited
# {"valid": false, "reason": "license expired on 2025-12-31"}                        exit 3
```

## Development

```bash
python3 -m unittest discover -s tests -v     # or: pytest
CERTPULSE_NETWORK_TESTS=1 python3 -m unittest discover -s tests   # opt-in real-network tests
python3 -m pip wheel . --no-deps -w dist     # build a wheel
```

## Upgrading from v0.2.0

- Config, usage and internal errors exit `3`. They used to exit `1` or `2`.
- Endpoints over the free limit make the run exit `2` (was `1`) and now fail `fail-on: critical`.
- Warnings come later by default (grace), and the critical limit shrinks for lifetimes under 42 days.
  If your config sets `critical_days: 7` or `renew_at_fraction: 0.6667` as in the old example, remove
  those lines to get the scaled defaults.
- All addresses of a host are checked, not only the first one that accepts a connection.
- Unknown and repeated config settings are errors, and the webhook no longer posts when everything is OK.

## Limitations (v0.3.0)

- Checks the leaf certificate only (no chain/OCSP/CT inspection yet).
- For certificates that fail verification, decoding uses CPython's internal
  `ssl._ssl._test_decode_cert`; if a future Python removes it, such endpoints report `HANDSHAKE_ERROR`.
- Certificates renewed on a fixed schedule later than the default point (some managed or manually
  renewed long-lived certs) will show `RENEWAL_OVERDUE`; set `renew_at_fraction` for those endpoints.
- No STARTTLS protocols (SMTP/IMAP) yet — direct TLS ports only.

## Guides

- [Monitoring Silent TLS & ACME Renewal Failures (Let's Encrypt expiry email sunset & SC-081 guide)](docs/sc081-letsencrypt-renewal-monitoring.md)

## License

Core: MIT (see `LICENSE`).

> Canonical web guide (SC-081 & Let's Encrypt expiry email sunset): <https://allworksai.com/products/certpulse-renewal-guard/guide> · Feedback & Pro questions: <https://github.com/AllWorksAI/certpulse-renewal-guard/issues/new/choose>
