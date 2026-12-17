import datetime as dt
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from certpulse import core  # noqa: E402
from certpulse.cli import build_parser, run_check, render_markdown  # noqa: E402
from certpulse.config import config_to_objects, parse_mini_yaml  # noqa: E402
from certpulse.core import Endpoint, Policy, evaluate, check_endpoint  # noqa: E402
from certpulse import _ed25519, license as license_mod  # noqa: E402
from certpulse.license import Ed25519Verifier, LicenseError, make_license, parse_license  # noqa: E402

TEST_SECRET = bytes(range(32))  # test-only key; production key never ships
TEST_SIGNER = Ed25519Verifier(secret=TEST_SECRET)
TEST_PUB_HEX = _ed25519.public_key(TEST_SECRET).hex()


def test_license(*a, **kw):
    return make_license(*a, verifier=TEST_SIGNER, **kw)

NOW = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc)


def fmt(d):
    return d.strftime("%b %d %H:%M:%S %Y GMT")


def cert(issued_days_ago, lifetime_days, sans=("example.com",)):
    nb = NOW - dt.timedelta(days=issued_days_ago)
    return {
        "notBefore": fmt(nb),
        "notAfter": fmt(nb + dt.timedelta(days=lifetime_days)),
        "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "R11"),)),
        "subject": ((("commonName", sans[0]),),),
        "subjectAltName": tuple(("DNS", s) for s in sans),
    }


EP = Endpoint("example.com")


class StatusRules(unittest.TestCase):
    def test_ok(self):
        r = evaluate(cert(10, 90), EP, Policy(), now=NOW)
        self.assertEqual(r.status, "OK")
        self.assertEqual(r.severity, "ok")

    def test_renewal_overdue_at_two_thirds(self):
        r = evaluate(cert(61, 90), EP, Policy(), now=NOW)  # 67.8% elapsed, 29 days left
        self.assertEqual(r.status, "RENEWAL_OVERDUE")
        self.assertEqual(r.severity, "warning")

    def test_renewal_overdue_47_day_cert(self):
        r = evaluate(cert(32, 47), EP, Policy(), now=NOW)  # 15 days left: "30-day" alert would be noise
        self.assertEqual(r.status, "RENEWAL_OVERDUE")

    def test_configurable_fraction(self):
        self.assertEqual(evaluate(cert(50, 90), EP, Policy(renew_at_fraction=0.5), now=NOW).status,
                         "RENEWAL_OVERDUE")
        ep = Endpoint("example.com", renew_at_fraction=0.9)
        self.assertEqual(evaluate(cert(61, 90), ep, Policy(), now=NOW).status, "OK")

    def test_expiring_critical(self):
        r = evaluate(cert(85, 90), EP, Policy(), now=NOW)
        self.assertEqual(r.status, "EXPIRING_CRITICAL")
        self.assertEqual(r.severity, "critical")

    def test_expired(self):
        self.assertEqual(evaluate(cert(100, 90), EP, Policy(), now=NOW).status, "EXPIRED")

    def test_hostname_mismatch(self):
        r = evaluate(cert(10, 90, sans=("other.org",)), EP, Policy(), now=NOW)
        self.assertEqual(r.status, "HOSTNAME_MISMATCH")
        r = evaluate(cert(10, 90), EP, Policy(), now=NOW, verify_error="hostname")
        self.assertEqual(r.status, "HOSTNAME_MISMATCH")

    def test_wildcard_matches(self):
        ep = Endpoint("api.example.com")
        self.assertEqual(evaluate(cert(10, 90, sans=("*.example.com",)), ep, Policy(), now=NOW).status, "OK")
        ep = Endpoint("a.b.example.com")
        self.assertEqual(evaluate(cert(10, 90, sans=("*.example.com",)), ep, Policy(), now=NOW).status,
                         "HOSTNAME_MISMATCH")

    def test_expected_min_issued_after(self):
        ep = Endpoint("example.com", expected_min_issued_after="2026-12-15")
        self.assertEqual(evaluate(cert(10, 90), ep, Policy(), now=NOW).status, "ISSUED_BEFORE_EXPECTED")
        self.assertEqual(evaluate(cert(1, 90), ep, Policy(), now=NOW).status, "OK")

    def test_handshake_error(self):
        def boom(ep, timeout):
            raise socket.timeout("timed out")
        r = check_endpoint(EP, Policy(), fetcher=boom, now=NOW)
        self.assertEqual(r.status, "HANDSHAKE_ERROR")
        self.assertEqual(core.exit_code([r]), 2)

    def test_untrusted_chain_is_handshake_error(self):
        r = check_endpoint(EP, Policy(), fetcher=lambda e, t: (cert(10, 90), "self-signed certificate"), now=NOW)
        self.assertEqual(r.status, "HANDSHAKE_ERROR")

    def test_exit_codes(self):
        ok = evaluate(cert(10, 90), EP, Policy(), now=NOW)
        warn = evaluate(cert(61, 90), EP, Policy(), now=NOW)
        self.assertEqual(core.exit_code([ok]), 0)
        self.assertEqual(core.exit_code([ok, warn]), 1)


def args_for(argv):
    return build_parser().parse_args(argv)


class CliAndLimits(unittest.TestCase):
    def setUp(self):
        self._pub = license_mod.PUBLIC_KEY_HEX
        license_mod.PUBLIC_KEY_HEX = TEST_PUB_HEX

    def tearDown(self):
        license_mod.PUBLIC_KEY_HEX = self._pub

    def run_cli(self, argv, fetcher=lambda e, t: (cert(10, 90, sans=(e.host,)), None), env_license=None):
        old = os.environ.pop("CERTPULSE_LICENSE", None)
        if env_license:
            os.environ["CERTPULSE_LICENSE"] = env_license
        out, err = io.StringIO(), io.StringIO()
        try:
            code = run_check(args_for(argv), fetcher=fetcher, out=out, err=err)
        finally:
            os.environ.pop("CERTPULSE_LICENSE", None)
            if old is not None:
                os.environ["CERTPULSE_LICENSE"] = old
        return code, out.getvalue(), err.getvalue()

    def hosts(self, n):
        argv = ["check", "--json"]
        for i in range(n):
            argv += ["--host", f"h{i}.example.com"]
        return argv

    def test_free_limit_10(self):
        code, out, err = self.run_cli(self.hosts(12))
        data = json.loads(out)
        self.assertEqual(len(data["results"]), 10)
        self.assertEqual(len(data["skipped"]), 2)
        self.assertEqual(code, 1)  # skipped endpoints never pass silently
        self.assertIn("free tier", err)

    def test_free_exactly_10_ok(self):
        code, out, _ = self.run_cli(self.hosts(10))
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["skipped"]), 0)

    def test_pro_license_unlimited(self):
        lic = json.dumps(test_license("Acme", "pro", "2099-01-01"))
        code, out, _ = self.run_cli(self.hosts(25), env_license=lic)
        data = json.loads(out)
        self.assertEqual(len(data["results"]), 25)
        self.assertEqual(code, 0)

    def test_forged_license_falls_back_to_free(self):
        lic = test_license("Acme", "pro", "2099-01-01")
        lic["customer"] = "Mallory"
        code, out, err = self.run_cli(self.hosts(12) + ["--license", json.dumps(lic)])
        self.assertEqual(len(json.loads(out)["results"]), 10)
        self.assertIn("license rejected", err)

    def test_webhook_requires_pro(self):
        _, _, err = self.run_cli(self.hosts(1) + ["--webhook", "http://127.0.0.1:9/x"])
        self.assertIn("requires a Pro license", err)

    def test_markdown_and_table(self):
        code, out, _ = self.run_cli(["check", "--markdown", "--host", "example.com"],
                                    fetcher=lambda e, t: (cert(61, 90), None))
        self.assertEqual(code, 1)
        self.assertIn("| WARN | `example.com` | RENEWAL_OVERDUE", out)
        code, out, _ = self.run_cli(["check", "--host", "example.com:8443"])
        self.assertIn("example.com:8443", out)

    def test_config_yaml(self):
        y = ("renew_at_fraction: 0.5  # tighter\ncritical_days: 10\nendpoints:\n  - example.com\n"
             "  - host: api.example.com\n    port: 8443\n    expected_min_issued_after: 2026-11-01\n"
             "  - internal.example.com:4443\n")
        policy, eps = config_to_objects(parse_mini_yaml(y))
        self.assertEqual(policy.renew_at_fraction, 0.5)
        self.assertEqual([e.label for e in eps], ["example.com", "api.example.com:8443", "internal.example.com:4443"])
        self.assertEqual(eps[1].expected_min_issued_after, "2026-11-01")
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write(y)
        try:
            code, out, _ = self.run_cli(["check", "--json", "--config", f.name])
            self.assertEqual(len(json.loads(out)["results"]), 3)
        finally:
            os.unlink(f.name)


class LicenseTests(unittest.TestCase):
    def test_roundtrip_and_expiry(self):
        lic = parse_license(json.dumps(test_license("Acme", "team", "2027-01-01", 50)),
                            verifier=TEST_SIGNER, today=dt.date(2026, 12, 1))
        self.assertEqual(lic.endpoint_limit, 50)
        with self.assertRaises(LicenseError):
            parse_license(json.dumps(test_license("Acme", "pro", "2026-01-01")), verifier=TEST_SIGNER,
                          today=dt.date(2026, 12, 1))

    def test_rfc8032_vector_1(self):
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb882"
                            "1590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertEqual(_ed25519.public_key(sk), pk)
        self.assertEqual(_ed25519.sign(sk, b""), sig)
        self.assertTrue(_ed25519.verify(pk, b"", sig))
        self.assertFalse(_ed25519.verify(pk, b"x", sig))
        self.assertFalse(_ed25519.verify(pk, b"", sig[:-1] + bytes([sig[-1] ^ 1])))

    def test_production_key_rejects_test_signed_and_v0(self):
        lic = test_license("Acme", "pro", "2099-01-01")
        with self.assertRaises(LicenseError):
            parse_license(json.dumps(lic))  # bundled production public key
        lic["signature"] = "v0:" + "0" * 64
        with self.assertRaises(LicenseError):
            parse_license(json.dumps(lic), verifier=TEST_SIGNER)

    def test_public_verifier_cannot_sign(self):
        with self.assertRaises(LicenseError):
            make_license("Acme", "pro", "2099-01-01")


@unittest.skipUnless(os.environ.get("CERTPULSE_NETWORK_TESTS"), "set CERTPULSE_NETWORK_TESTS=1 to run")
class RealNetwork(unittest.TestCase):
    def test_real_host(self):
        r = check_endpoint(Endpoint("example.com"), Policy())
        self.assertIn(r.status, {"OK", "RENEWAL_OVERDUE", "EXPIRING_CRITICAL"})
        self.assertIsNotNone(r.not_after)

    def _badssl(self, host):
        r = check_endpoint(Endpoint(host), Policy(timeout=8))
        if r.status == "HANDSHAKE_ERROR" and any(s in r.detail for s in ("Timeout", "timed out", "Reset", "Refused")):
            self.skipTest(f"{host} unreachable from this network")
        return r

    def test_expired_badssl(self):
        self.assertEqual(self._badssl("expired.badssl.com").status, "EXPIRED")

    def test_wrong_host_badssl(self):
        self.assertEqual(self._badssl("wrong.host.badssl.com").status, "HOSTNAME_MISMATCH")


if __name__ == "__main__":
    unittest.main()
