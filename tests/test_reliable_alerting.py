"""Regression tests for the defects found in the v0.2.0 review (fixed in v0.3.0)."""
import datetime as dt
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

import certpulse  # noqa: E402
from certpulse import _ed25519, cli, core, license as license_mod  # noqa: E402
from certpulse.config import config_to_objects, parse_mini_yaml  # noqa: E402
from certpulse.core import Endpoint, Policy, check_endpoint, evaluate  # noqa: E402
from certpulse.license import Ed25519Verifier, make_license  # noqa: E402

NOW = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc)
SEED = bytes(range(1, 33))  # throwaway test key
PUB_HEX = _ed25519.public_key(SEED).hex()
LE_SHORT = 160 / 24  # Let's Encrypt "shortlived" profile: 160 hours


def cert(age_days, lifetime_days, sans=("example.com",), now=NOW):
    fmt = "%b %d %H:%M:%S %Y GMT"
    nb = now - dt.timedelta(days=age_days)
    return {"notBefore": nb.strftime(fmt), "notAfter": (nb + dt.timedelta(days=lifetime_days)).strftime(fmt),
            "issuer": ((("commonName", "Test CA"),),), "subject": ((("commonName", sans[0]),),),
            "subjectAltName": tuple(("DNS", s) for s in sans)}


def status(age, lifetime, policy=None, endpoint=None, **kw):
    return evaluate(cert(age, lifetime), endpoint or Endpoint("example.com"), policy or Policy(), now=NOW, **kw)


def healthy(endpoint, timeout):
    return cert(1, 90, sans=(endpoint.host,), now=dt.datetime.now(dt.timezone.utc)), None


def overdue(endpoint, timeout):
    return cert(75, 90, sans=(endpoint.host,), now=dt.datetime.now(dt.timezone.utc)), None


def run_cli(argv, fetcher=healthy, env_license=""):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, {"CERTPULSE_LICENSE": env_license}), \
            mock.patch.object(license_mod, "PUBLIC_KEY_HEX", PUB_HEX):
        code = cli.run_check(cli.build_parser().parse_args(argv), fetcher=fetcher, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def signed(plan="pro", expires="2099-01-01", endpoints=0):
    return json.dumps(make_license("Acme", plan, expires, endpoints, verifier=Ed25519Verifier(secret=SEED)))


def run_process(*argv, env=None, stdin=None):
    """Run the real CLI as a process, so the exit code is the one a shell would see."""
    full = {**os.environ, "PYTHONPATH": SRC, "CERTPULSE_LICENSE": "", **(env or {})}
    return subprocess.run([sys.executable, "-m", "certpulse.cli", *argv], env=full, input=stdin,
                          capture_output=True, text=True, timeout=60)


class TempFiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(text))
        return path


class Thresholds(unittest.TestCase):
    # 1. critical threshold and renewal point scale with the certificate lifetime
    def test_healthy_short_lived_cert_is_ok(self):
        for age in (0.1, 1, 2, 3.3):
            self.assertEqual(status(age, LE_SHORT).status, "OK", age)

    def test_short_lived_cert_still_alerts_when_renewal_fails(self):
        self.assertEqual(status(4.5, LE_SHORT).status, "RENEWAL_OVERDUE")
        # a daily check sees at least one critical result before expiry
        self.assertEqual(status(LE_SHORT - 1.05, LE_SHORT).status, "EXPIRING_CRITICAL")

    def test_critical_stays_seven_days_for_longer_certs(self):
        for lifetime in (47, 90, 200):
            self.assertEqual(status(lifetime - 6.9, lifetime).status, "EXPIRING_CRITICAL", lifetime)
            self.assertEqual(status(lifetime - 7.1, lifetime).status, "RENEWAL_OVERDUE", lifetime)

    def test_explicit_critical_days_wins(self):
        self.assertEqual(status(1, LE_SHORT, Policy(critical_days=7)).status, "EXPIRING_CRITICAL")
        ep = Endpoint("example.com", critical_days=6)
        self.assertEqual(status(1, LE_SHORT, endpoint=ep).status, "EXPIRING_CRITICAL")

    def test_renewal_point_half_under_ten_days(self):
        no_grace = Policy(grace_fraction=0)
        self.assertEqual(status(4.9, 9.9, no_grace).status, "OK")
        self.assertEqual(status(5.0, 9.9, no_grace).status, "RENEWAL_OVERDUE")
        self.assertEqual(status(6.6, 10, no_grace).status, "OK")
        self.assertEqual(status(6.7, 10, no_grace).status, "RENEWAL_OVERDUE")

    # 4. grace period
    def test_healthy_cert_renewed_by_a_daily_job_never_alerts(self):
        """The client looks once a day, so it may renew up to 24 h after the renewal point."""
        for lifetime, point in ((LE_SHORT, 1 / 2), (47, 2 / 3), (64, 2 / 3), (90, 2 / 3)):
            for late in (0, 0.5, 0.99):
                self.assertEqual(status(lifetime * point + late, lifetime).status, "OK", (lifetime, late))

    def test_overdue_after_grace(self):
        self.assertEqual(status(64, 90).status, "OK")
        self.assertEqual(status(65, 90).status, "RENEWAL_OVERDUE")
        self.assertEqual(status(34, 47).status, "RENEWAL_OVERDUE")

    def test_grace_is_configurable(self):
        self.assertEqual(status(61, 90, Policy(grace_fraction=0)).status, "RENEWAL_OVERDUE")
        self.assertEqual(status(70, 90, Policy(grace_fraction=0.2)).status, "OK")
        ep = Endpoint("example.com", grace_fraction=0)
        self.assertEqual(status(61, 90, endpoint=ep).status, "RENEWAL_OVERDUE")

    def test_default_grace_never_hides_the_warning_for_tiny_lifetimes(self):
        self.assertEqual(status(0.8, 1).status, "RENEWAL_OVERDUE")

    def test_long_lived_wording_does_not_blame_automation(self):
        r = status(160, 200)
        self.assertEqual(r.status, "RENEWAL_OVERDUE")
        self.assertNotIn("automation has likely failed", r.detail)
        self.assertIn("manual", r.detail)
        self.assertIn("automation has likely failed", status(70, 90).detail)


class Ranking(unittest.TestCase):
    # 3. trust problems outrank RENEWAL_OVERDUE
    def test_untrusted_past_renewal_point_is_critical(self):
        for age in (10, 70, 85):
            r = check_endpoint(Endpoint("example.com"), Policy(), now=NOW,
                               fetcher=lambda e, t: (cert(age, 90), "self-signed certificate"))
            self.assertEqual((r.status, r.severity), ("HANDSHAKE_ERROR", "critical"), age)
            self.assertIn("self-signed", r.detail)

    def test_hostname_and_expired_outrank_overdue(self):
        self.assertEqual(status(70, 90, verify_error="hostname").status, "HOSTNAME_MISMATCH")
        self.assertEqual(status(95, 90, verify_error="certificate has expired").status, "EXPIRED")

    def test_expired_intermediate_is_not_reported_ok(self):
        """OpenSSL says "certificate has expired" for any cert in the chain, not just the leaf."""
        r = check_endpoint(Endpoint("example.com"), Policy(), now=NOW,
                           fetcher=lambda e, t: (cert(10, 90), "certificate has expired"))
        self.assertEqual((r.status, r.severity), ("HANDSHAKE_ERROR", "critical"))


class ConfigParsing(TempFiles):
    # 5. YAML subset
    def labels(self, text):
        return [e.label for e in config_to_objects(parse_mini_yaml(textwrap.dedent(text)))[1]]

    def test_flow_list(self):
        self.assertEqual(self.labels("endpoints: [a.com, b.com]\n"), ["a.com", "b.com"])
        self.assertEqual(self.labels("endpoints: ['a.com', \"b.com:8443\",]  # two\n"), ["a.com", "b.com:8443"])
        self.assertEqual(self.labels("endpoints: [\n  a.com,  # first\n  b.com\n]\ntimeout: 5\n"), ["a.com", "b.com"])
        self.assertEqual(parse_mini_yaml("endpoints: []\n"), {"endpoints": []})

    def test_unindented_list_and_document_marker(self):
        self.assertEqual(self.labels("---\nendpoints:\n- a.com\n- host: b.com\n  port: 8443\ntimeout: 5\n"),
                         ["a.com", "b.com:8443"])

    def test_unrepresentable_yaml_is_an_error(self):
        for text in (
            "endpoints: {host: a.com}", "endpoints:\n  - {host: a.com}", "endpoints:\n  - [a.com]",
            "endpoints: [a.com, [b.com]]", "endpoints: [a.com, b.com", "endpoints: [a.com] b.com",
            "endpoints: [a.com,, b.com]", "endpoints: [host: a.com]", "endpoints: &x [a.com]",
            "endpoints: |\n  a.com", "endpoints:\n  a.com: {}", "endpoints:\n  - a.com\n    b.com",
            "endpoints:\n  - host: a.com\n      port: 1", "endpoints:\n  - host: a.com\n    tags:\n      - x",
            "endpoints:\n  - a.com\n - b.com", "endpoints:\n\t- a.com", "endpoints:\n  - *x", "endpoints:\n  -",
            "endpoints:\n  - 'a.com", "endpoints:\n  - \"a\\x2ecom\"", "timeout: 5\ntimeout: 6", "timeout:5",
            "<<: x", "a.com", "- a.com", "timeout: 5\n---\ntimeout: 6", "timeout: a: b",
        ):
            with self.subTest(text), self.assertRaises(ValueError):
                parse_mini_yaml(text)

    def assert_config_error(self, p, *needles):
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertNotIn("Traceback", p.stderr)
        for n in needles:
            self.assertIn(n, p.stderr)

    # 2 + 6. every config or usage error exits 3 with a message, never a traceback
    def test_config_errors_exit_3(self):
        cases = {
            "endpoints: {host: a.com}": "endpoints",
            "endpoints: 127.0.0.1": "endpoints",
            "endpoints:\n  - host: 127.0.0.1\n    expected_min_issued_after: next tuesday": "expected_min_issued_after",
            "endpoints:\n  - host: 127.0.0.1\n    expected_min_issued_aftr: 2026-01-01": "expected_min_issued_aftr",
            "endpoints:\n  - port: 443": "host",
            "endpoints:\n  - host: 127.0.0.1\n    port: 0": "port",
            "endpoints:\n  - host: 127.0.0.1\n    port: https": "port",
            "endpoints:\n  - http://example.com": "http://example.com",
            "critical_days: soon\nendpoints: [127.0.0.1]": "critical_days",
            "renew_at_fraction: 66\nendpoints: [127.0.0.1]": "renew_at_fraction",
            "grace_fraction: 0.5\nendpoints: [127.0.0.1]": "grace_fraction",
            "timeout: 0\nendpoints: [127.0.0.1]": "timeout",
            "timeout: 5": "no endpoints",
        }
        for text, needle in cases.items():
            with self.subTest(text):
                self.assert_config_error(run_process("check", "--config", self.write("c.yml", text)), needle)
        self.assert_config_error(run_process("check", "--config", self.write("c.json", "{nope")), "JSON")
        self.assert_config_error(run_process("check", "--config", self.write("c.json", "[1]")))
        self.assert_config_error(run_process("check", "--config", os.path.join(self.tmp, "missing.yml")), "missing.yml")

    def test_host_errors_exit_3(self):
        for host in ("http://example.com", "example.com:abc", "example.com:99999", "example.com:", ":443",
                     "ftp://example.com", "example.com/path", "a:b:c", "[::1", ""):
            with self.subTest(host):
                self.assert_config_error(run_process("check", "--host", host), "certpulse:")

    def test_usage_errors_exit_3(self):
        for argv in ((), ("check",), ("check", "--nope"), ("nope",), ("check", "--critical-days", "x")):
            with self.subTest(argv):
                self.assert_config_error(run_process(*argv))

    def test_internal_error_exits_3(self):
        err = io.StringIO()
        with mock.patch.object(cli, "run_check", side_effect=RuntimeError("boom")), mock.patch("sys.stderr", err):
            self.assertEqual(cli.main(["check", "--host", "example.com"]), 3)
        self.assertIn("boom", err.getvalue())

    def test_valid_host_forms(self):
        for spec, label in (("https://example.com/x", "example.com"), ("https://example.com:8443/", "example.com:8443"),
                            ("[::1]:8443", "::1:8443"), ("::1", "::1"), ("10.0.0.1:444", "10.0.0.1:444")):
            self.assertEqual(core.parse_endpoint(spec).label, label)


class Skipped(unittest.TestCase):
    # 2. endpoints over the free limit can not look like success
    ARGS = [a for i in range(11) for a in ("--host", f"h{i}.example.com")]

    def test_skipped_is_critical_and_visible_in_every_format(self):
        code, out, _ = run_cli(["check", "--markdown"] + self.ARGS)
        self.assertEqual(code, 2)
        self.assertIn("overall: **CRITICAL**", out)
        self.assertIn("| CRIT | `h10.example.com` | NOT_CHECKED", out)
        code, out, _ = run_cli(["check"] + self.ARGS)
        self.assertEqual(code, 2)
        self.assertRegex(out, r"CRIT\s+h10\.example\.com\s+NOT_CHECKED")
        code, out, _ = run_cli(["check", "--json"] + self.ARGS)
        self.assertEqual((json.loads(out)["exit_code"], json.loads(out)["skipped"]), (2, ["h10.example.com"]))

    # 7. only pro/team unlock anything
    def test_signed_free_plan_does_not_unlock(self):
        for plan in ("free", "trial"):
            code, out, _ = run_cli(["check", "--json"] + self.ARGS, env_license=signed(plan))
            self.assertEqual((code, len(json.loads(out)["results"])), (2, 10), plan)
        for plan in ("pro", "team"):
            code, out, _ = run_cli(["check", "--json"] + self.ARGS, env_license=signed(plan))
            self.assertEqual((code, len(json.loads(out)["results"])), (0, 11), plan)

    def test_rejected_license_is_visible_in_report_without_leaking_it(self):
        code, out, err = run_cli(["check", "--markdown", "--host", "example.com"], env_license="SECRET-not-a-file")
        self.assertEqual(code, 0)
        self.assertIn("license rejected", out)
        self.assertNotIn("SECRET", out + err)


class Retry(unittest.TestCase):
    # 6. bounded retry
    def setUp(self):
        p = mock.patch("time.sleep")
        self.sleep = p.start()
        self.addCleanup(p.stop)

    def check(self, *outcomes):
        fetcher = mock.Mock(side_effect=list(outcomes))
        return check_endpoint(Endpoint("example.com"), Policy(), fetcher=fetcher, now=NOW), fetcher.call_count

    def test_transient_failure_recovers(self):
        r, calls = self.check(ConnectionResetError("reset"), TimeoutError("timed out"), (cert(10, 90), None))
        self.assertEqual((r.status, calls), ("OK", 3))

    def test_retry_is_bounded(self):
        r, calls = self.check(*[ConnectionRefusedError("refused")] * 10)
        self.assertEqual((r.status, calls), ("HANDSHAKE_ERROR", 3))
        self.assertIn("3 attempts", r.detail)

    def test_protocol_error_is_not_retried(self):
        import ssl
        r, calls = self.check(ssl.SSLError(1, "no protocols available"))
        self.assertEqual((r.status, calls), ("HANDSHAKE_ERROR", 1))


class Webhook(unittest.TestCase):
    # 6. webhook posts problems only unless told otherwise
    def posts(self, *extra, fetcher=healthy, hosts=("example.com",)):
        argv = ["check", "--webhook", "https://hooks.invalid/SECRET", *extra]
        for h in hosts:
            argv += ["--host", h]
        with mock.patch("urllib.request.urlopen") as urlopen:
            run_cli(argv, fetcher=fetcher, env_license=signed())
        return [json.loads(c.args[0].data) for c in urlopen.call_args_list]

    def test_silent_when_ok(self):
        self.assertEqual(self.posts(), [])

    def test_posts_on_problem(self):
        body, = self.posts(fetcher=overdue)
        self.assertIn("RENEWAL_OVERDUE", body["text"])

    def test_always(self):
        body, = self.posts("--webhook-always")
        self.assertIn("OK", body["text"])

    def test_skipped_endpoints_are_a_problem(self):
        with mock.patch("urllib.request.urlopen") as urlopen:
            run_cli(["check", "--webhook", "https://hooks.invalid/x", "--host", "a.com", "--host", "b.com"],
                    env_license=signed(endpoints=1))
        self.assertIn("b.com: NOT_CHECKED", json.loads(urlopen.call_args.args[0].data)["text"])

    def test_failed_delivery_is_in_report_without_the_url(self):
        with mock.patch("urllib.request.urlopen", side_effect=ValueError("unknown url type: 'hooks/SECRET'")):
            _, out, err = run_cli(["check", "--markdown", "--webhook", "hooks/SECRET", "--host", "a.com"],
                                  fetcher=overdue, env_license=signed())
        self.assertIn("webhook", out)
        self.assertNotIn("SECRET", out + err)


@unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
class ActionShell(TempFiles):
    """Runs the real `run:` block of action.yml against the real CLI with a canned certificate."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            block = re.search(r"- name: Run certpulse\n.*?      run: \|\n(.*)", f.read(), re.S).group(1)
        self.script = self.write("step.sh", textwrap.dedent(block))

    def step(self, fail_on, fetcher="healthy", hosts="", config="", wrapper=None):
        exe = self.write("certpulse", wrapper or f"""\
            #!{sys.executable}
            import functools, sys
            sys.path[:0] = [{SRC!r}, {os.path.dirname(os.path.abspath(__file__))!r}]
            import test_reliable_alerting as t
            t.cli.check_endpoint = functools.partial(t.check_endpoint, fetcher=t.{fetcher})
            sys.exit(t.cli.main())
            """)
        os.chmod(exe, os.stat(exe).st_mode | stat.S_IXUSR)
        for name in ("summary", "output"):
            self.write(name, "")
        env = {**os.environ, "PATH": self.tmp + os.pathsep + os.environ["PATH"], "RUNNER_TEMP": self.tmp,
               "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "summary"),
               "GITHUB_OUTPUT": os.path.join(self.tmp, "output"), "CERTPULSE_LICENSE": "", "CP_CONFIG": config,
               "CP_HOSTS": hosts, "CP_WEBHOOK": "", "CP_WEBHOOK_ALWAYS": "false", "CP_FAIL_ON": fail_on}
        p = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", self.script], env=env,
                           capture_output=True, text=True, timeout=60)
        with open(env["GITHUB_STEP_SUMMARY"]) as f, open(env["GITHUB_OUTPUT"]) as g:
            outputs = dict(line.rstrip("\n").split("=", 1) for line in g)
            self.report = outputs["report"]
            return p.returncode, f.read(), outputs["exit-code"]

    def matrix(self, **kw):
        return [self.step(f, **kw)[0] for f in ("warning", "critical", "never")]

    def test_healthy_and_warning(self):
        self.assertEqual(self.matrix(hosts="a.com, b.com"), [0, 0, 0])
        self.assertEqual(self.matrix(hosts="a.com", fetcher="overdue"), [1, 0, 0])

    def test_critical(self):
        self.assertEqual(self.matrix(hosts="127.0.0.1", fetcher="expired"), [2, 2, 0])

    def test_skipped_fails_warning_and_critical(self):
        hosts = " ".join(f"h{i}.com" for i in range(11))
        self.assertEqual(self.matrix(hosts=hosts), [2, 2, 0])
        self.assertIn("NOT_CHECKED", self.step("critical", hosts=hosts)[1])

    def test_second_use_in_a_job_keeps_the_first_report(self):
        reports = []
        for host in ("first.example", "second.example"):
            self.step("never", hosts=host)
            reports.append((host, self.report))
        for host, report in reports:
            with open(report) as f:
                self.assertIn(f"`{host}`", f.read())
            self.assertTrue(os.path.exists(os.path.join(os.path.dirname(report), "errors.txt")))

    def test_config_error_always_fails(self):
        self.assertEqual(self.matrix(config=os.path.join(self.tmp, "missing.yml")), [3, 3, 3])
        self.assertEqual(self.matrix(), [3, 3, 3])  # no endpoints
        _, summary, code = self.step("never", hosts="http://a.com")
        self.assertEqual(code, "3")
        self.assertIn("did not run", summary)
        self.assertIn("http://a.com", summary)

    def test_crash_with_exit_1_is_not_a_warning(self):
        crash = f"#!{sys.executable}\nraise ImportError('broken install')\n"
        self.assertEqual(self.matrix(hosts="a.com", wrapper=crash), [3, 3, 3])
        self.assertEqual(self.step("never", hosts="a.com", wrapper=crash)[2], "3")


def expired(endpoint, timeout):
    return cert(100, 90, sans=(endpoint.host,), now=dt.datetime.now(dt.timezone.utc)), None


class LicenseCommand(TempFiles):
    def run_license(self, *argv, env_license=""):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"CERTPULSE_LICENSE": env_license}), mock.patch("sys.stdout", out), \
                mock.patch.object(license_mod, "PUBLIC_KEY_HEX", PUB_HEX):
            return cli.main(["license", *argv]), out.getvalue()

    def test_valid(self):
        path = self.write("lic.json", signed())
        for src in (path, signed()):
            code, out = self.run_license("--license", src, "--json")
            self.assertEqual(code, 0)
            self.assertIn('"valid": true', out)
            self.assertEqual(json.loads(out), {"valid": True, "plan": "pro", "expires": "2099-01-01",
                                               "endpoint_limit": None})
        self.assertEqual(json.loads(self.run_license("--json", env_license=signed("team", endpoints=50))[1])
                         ["endpoint_limit"], 50)
        self.assertEqual(json.loads(self.run_license("--license", signed("free"), "--json")[1])["endpoint_limit"], 10)
        self.assertEqual(self.run_license("--license", path)[0], 0)

    def test_invalid(self):
        tampered = signed().replace("Acme", "Evil")
        for src in (tampered, signed(expires="2020-01-01"), "{nope", os.path.join(self.tmp, "none.json"),
                    self.write("n.json", "5"), self.write("l.json", "[]")):
            code, out = self.run_license("--license", src, "--json")
            self.assertEqual(code, 3, src)
            self.assertIs(json.loads(out)["valid"], False)
            self.assertTrue(json.loads(out)["reason"])
            self.assertEqual(self.run_license("--license", src)[0], 3)

    def test_missing(self):
        p = run_process("license", "--json")
        self.assertEqual((p.returncode, json.loads(p.stdout)["valid"]), (3, False))
        self.assertNotIn('"valid": true', p.stdout)


class IssueLicenseTool(TempFiles):
    ORDER = {"customer": "Acme", "plan": "pro", "expires": "2099-01-01", "entitlement": {"endpoints": 0}}

    def issue(self, order, seed=SEED.hex() + "\n", pub=PUB_HEX, **env):
        full = {**os.environ, "NEWBIZ_LICENSE_KEY_FILE": self.write("test.seed", seed), **env}
        full.pop("NEWBIZ_LICENSE_PUBLIC_KEY_HEX", None)
        if pub:
            full["NEWBIZ_LICENSE_PUBLIC_KEY_HEX"] = pub
        p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "issue_license.py")], env=full, text=True,
                           input=order if isinstance(order, str) else json.dumps(order), capture_output=True)
        self.assertNotIn(SEED.hex(), p.stdout + p.stderr)
        return p

    def test_issued_license_is_accepted_by_the_cli(self):
        p = self.issue(self.ORDER)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        with mock.patch.object(license_mod, "PUBLIC_KEY_HEX", PUB_HEX):
            lic = license_mod.parse_license(p.stdout)
        self.assertEqual((lic.customer, lic.plan, lic.expires, lic.endpoint_limit), ("Acme", "pro", "2099-01-01", None))

    def test_key_that_does_not_match_the_bundled_public_key_is_refused(self):
        p = self.issue(self.ORDER, pub=None)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "")
        self.assertIn("public key", p.stderr)

    def test_bad_input(self):
        o = self.ORDER
        for order in ("", "nope", "[]", {**o, "plan": "free"}, {**o, "customer": " "}, {**o, "expires": "2020-01-01"},
                      {**o, "expires": "soon"}, {**o, "entitlement": {"endpoints": -1}},
                      {**o, "entitlement": {"endpoints": "0"}}, {**o, "entitlement": {}},
                      {k: v for k, v in o.items() if k != "expires"}):
            with self.subTest(order):
                p = self.issue(order)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(p.stdout, "")
                self.assertTrue(p.stderr.startswith("issue_license:"), p.stderr)

    def test_bad_seed(self):
        for seed in ("", "abcd", "z" * 64, SEED.hex()[:-2] + "zz"):
            p = self.issue(self.ORDER, seed=seed)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn("Traceback", p.stderr)
        p = self.issue(self.ORDER, NEWBIZ_LICENSE_KEY_FILE="")
        self.assertIn("NEWBIZ_LICENSE_KEY_FILE", p.stderr)


class Metadata(unittest.TestCase):
    def test_versions_agree(self):
        for name in ("pyproject.toml", "newbiz-product.yaml"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                self.assertIn(f'"{certpulse.__version__}"', f.read(), name)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertEqual(set(re.findall(r"certpulse-renewal-guard@v([\d.]+\d)", f.read())), {certpulse.__version__})

    def test_example_config_parses(self):
        with open(os.path.join(ROOT, "examples", "certpulse.yml"), encoding="utf-8") as f:
            self.assertEqual(len(config_to_objects(parse_mini_yaml(f.read()))[1]), 3)


if __name__ == "__main__":
    unittest.main()
