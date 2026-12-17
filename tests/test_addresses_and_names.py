"""Regression tests for the pre-release review of v0.3.0: names, several addresses, duplicate keys, BOM."""
import datetime as dt
import errno
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from certpulse import _ed25519, cli, core, license as license_mod  # noqa: E402
from certpulse.config import load_config  # noqa: E402
from certpulse.core import ConfigError, Endpoint, Policy, check_endpoint, hostname_matches  # noqa: E402
from certpulse.license import Ed25519Verifier, load_license, make_license  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

NOW = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc)
V4, V4B, V6, V6B = "192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"


def cert(age_days, lifetime_days=90):
    fmt = "%b %d %H:%M:%S %Y GMT"
    nb = NOW - dt.timedelta(days=age_days)
    return {"notBefore": nb.strftime(fmt), "notAfter": (nb + dt.timedelta(days=lifetime_days)).strftime(fmt),
            "subjectAltName": (("DNS", "example.com"),)}, None


GOOD, OVERDUE, EXPIRED = cert(10), cert(75), cert(93)
UNREACHABLE = OSError(errno.ENETUNREACH, "Network is unreachable")
REFUSED = ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
TIMEOUT = TimeoutError("timed out")
TLS_ERROR = ssl.SSLError(1, "tlsv1 alert internal error")


def addrinfo(*addresses, port=443):
    """A getaddrinfo() answer; like the real one it repeats addresses when no socket type is given."""
    def lookup(host, *args, **kw):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (a, port, 0, 0)) if ":" in a else
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]
    return mock.patch("socket.getaddrinfo", side_effect=lookup)


class SeveralAddresses(unittest.TestCase):
    """The network is replaced below the retry and selection logic; LocalServers uses real sockets."""

    def check(self, outcomes, **kw):
        self.calls = []

        def fetch(endpoint, timeout, address):
            ip = address[1][0]
            self.calls.append(ip)
            o = outcomes[ip]
            o = o.pop(0) if isinstance(o, list) else o
            if isinstance(o, Exception):
                raise o
            return o
        with addrinfo(*outcomes, *outcomes), mock.patch.object(core, "fetch_cert", fetch), mock.patch("time.sleep"):
            return check_endpoint(Endpoint("example.com", **kw), Policy(), now=NOW)

    def test_every_distinct_address_is_checked_once(self):
        r = self.check({V4: GOOD, V4B: GOOD, V6: GOOD})
        self.assertEqual((r.status, sorted(self.calls)), ("OK", sorted([V4, V4B, V6])))
        self.assertEqual(r.detail, "80 days left, 11% of lifetime elapsed")
        self.assertEqual([a["address"] for a in r.addresses], [V4, V4B, V6])

    def test_worst_address_wins_and_is_named_wherever_it_is_in_the_list(self):
        for order in ((V4, V4B, V6), (V6, V4B, V4)):
            r = self.check({a: EXPIRED if a == V4B else GOOD for a in order})
            self.assertEqual((r.status, r.severity), ("EXPIRED", "critical"))
            self.assertEqual(r.detail, f"{V4B}: expired 3.0 days ago")

    def test_other_problems_are_listed(self):
        r = self.check({V4: OVERDUE, V4B: EXPIRED, V6: GOOD, V6B: EXPIRED})
        self.assertEqual(r.detail, f"{V4B}, {V6B}: expired 3.0 days ago; also {V4}: RENEWAL_OVERDUE")

    def test_problem_on_all_addresses_needs_no_address(self):
        self.assertEqual(self.check({V4: EXPIRED, V6: EXPIRED}).detail, "expired 3.0 days ago")

    def test_ok_shows_the_oldest_certificate(self):
        self.assertEqual(self.check({V4: cert(1), V4B: cert(30)}).days_remaining, 60)

    def test_no_ipv6_connectivity_is_ignored(self):
        for code in ("ENETUNREACH", "EHOSTUNREACH", "EADDRNOTAVAIL"):
            e = OSError(getattr(errno, code), "no route")
            r = self.check({V6: e, V6B: e, V4: GOOD})
            self.assertEqual((r.status, r.detail), ("OK", "80 days left, 11% of lifetime elapsed"), code)
            self.assertEqual(self.calls.count(V6), 1)  # no pause for retries
            self.assertEqual([a["status"] for a in r.addresses], ["NO_ROUTE", "NO_ROUTE", "OK"])
        self.assertEqual(self.check({V6: UNREACHABLE, V4: EXPIRED}).detail, "expired 3.0 days ago")

    def test_refused_and_timed_out_addresses_are_visible_but_do_not_hide_the_certificate(self):
        for e in (REFUSED, TIMEOUT):
            for found, status in ((GOOD, "OK"), (OVERDUE, "RENEWAL_OVERDUE")):
                r = self.check({V6: e, V4: found})
                self.assertEqual(r.status, status)
                self.assertIn(f"; no answer from {V6}: {type(e).__name__}", r.detail)
                self.assertEqual(r.addresses[0]["status"], "NO_ANSWER")
                self.assertIsNotNone(r.not_after)

    def test_dead_address_in_a_family_that_works_is_visible(self):
        r = self.check({V4: GOOD, V4B: OSError(errno.EHOSTUNREACH, "No route to host")})
        self.assertIn(f"no answer from {V4B}", r.detail)

    def test_broken_tls_on_one_address_counts(self):
        for e in (TLS_ERROR, ConnectionResetError("reset")):
            r = self.check({V4: GOOD, V4B: e})
            self.assertEqual(r.status, "HANDSHAKE_ERROR")
            self.assertTrue(r.detail.startswith(f"{V4B}: "), r.detail)

    def test_no_address_answers(self):
        r = self.check({V6: UNREACHABLE, V4: REFUSED})
        self.assertEqual((r.status, r.severity), ("HANDSHAKE_ERROR", "critical"))
        self.assertIn("refused", r.detail)
        self.assertEqual(self.check({V6: UNREACHABLE}).status, "HANDSHAKE_ERROR")
        self.assertEqual(self.check({V6: UNREACHABLE, V4: UNREACHABLE}).status, "HANDSHAKE_ERROR")

    def test_only_failed_addresses_are_retried(self):
        r = self.check({V4: GOOD, V4B: [REFUSED, TIMEOUT, EXPIRED]})
        self.assertEqual((r.status, self.calls.count(V4), self.calls.count(V4B)), ("EXPIRED", 1, 3))
        r = self.check({V4: [UNREACHABLE, GOOD], V6: [UNREACHABLE] * 2})  # the network was down for a moment
        self.assertEqual(r.status, "OK")

    def test_silence_in_a_retry_does_not_undo_an_untrusted_certificate(self):
        untrusted = ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate")
        r = self.check({V4: GOOD, V4B: [untrusted, TIMEOUT, TIMEOUT]})
        self.assertEqual(r.status, "HANDSHAKE_ERROR")
        self.assertIn("self-signed", r.detail)

    def test_name_lookup_is_retried_and_reported(self):
        e = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        with mock.patch("socket.getaddrinfo", side_effect=e) as lookup, mock.patch("time.sleep"):
            r = check_endpoint(Endpoint("nope.invalid"), Policy(), now=NOW)
        self.assertEqual((r.status, lookup.call_count), ("HANDSHAKE_ERROR", 3))
        self.assertIn("gaierror", r.detail)
        self.assertIn("3 attempts", r.detail)

    def test_host_with_many_addresses_is_one_endpoint(self):
        argv = ["check", "--json"] + [a for i in range(10) for a in ("--host", f"h{i}.example.com")]
        out, err = io.StringIO(), io.StringIO()
        now = dt.datetime.now(dt.timezone.utc)
        shifted = {**GOOD[0], "notBefore": (now - dt.timedelta(days=1)).strftime("%b %d %H:%M:%S %Y GMT"),
                   "notAfter": (now + dt.timedelta(days=89)).strftime("%b %d %H:%M:%S %Y GMT")}
        with addrinfo(V4, V4B, V6), mock.patch.object(core, "fetch_cert", lambda *a: (shifted, None)), \
                mock.patch.dict(os.environ, {"CERTPULSE_LICENSE": ""}):
            code = cli.run_check(cli.build_parser().parse_args(argv), out=out, err=err)
        data = json.loads(out.getvalue())
        self.assertEqual((code, len(data["results"]), data["skipped"]), (0, 10, []))
        self.assertEqual(len(data["results"][0]["addresses"]), 3)


class Names(unittest.TestCase):
    def test_openssl_decides_whether_a_verified_name_is_valid(self):
        for host in ("münchen.de", "::1", "anything.example"):
            self.assertEqual(core.evaluate(GOOD[0], Endpoint(host), Policy(), now=NOW).status, "OK", host)

    def test_untrusted_certificate_for_the_right_name_is_not_called_a_mismatch(self):
        for host, san in (("münchen.de", "xn--mnchen-3ya.de"), ("::1", "0:0:0:0:0:0:0:1"), ("Example.com.", "example.com"),
                          ("a.münchen.de", "*.xn--mnchen-3ya.de")):
            c = {**GOOD[0], "subjectAltName": (("DNS", san),)}
            r = core.evaluate(c, Endpoint(host), Policy(), now=NOW, verify_error="self-signed certificate")
            self.assertEqual(r.status, "HANDSHAKE_ERROR", host)
            self.assertFalse(hostname_matches("other.example", [san]))

    def test_one_trailing_dot_is_stripped(self):
        self.assertEqual(Endpoint("example.com.").sni, "example.com")
        self.assertEqual(Endpoint("192.0.2.1", server_name="example.com.").sni, "example.com")


CNF = """\
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3
[dn]
CN = certpulse test
[v3]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,digitalSignature
subjectKeyIdentifier = hash
subjectAltName = {san}
"""


class LocalServers(unittest.TestCase):
    """Real TLS servers on loopback addresses, real name verification; only DNS is replaced."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("needs the openssl command")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = tmp.name
        cls.good = cls.make_cert("good", "DNS:xn--mnchen-3ya.de,DNS:example.com,IP:0:0:0:0:0:0:0:1,IP:127.0.0.1")
        cls.other = cls.make_cert("other", "DNS:other.example")
        bundle = os.path.join(cls.tmp, "bundle.pem")
        with open(bundle, "w") as out:
            for pem, _ in (cls.good, cls.other):
                with open(pem) as f:
                    out.write(f.read())
        trust = mock.patch.dict(os.environ, {"SSL_CERT_FILE": bundle})
        trust.start()
        cls.addClassCleanup(trust.stop)

    @classmethod
    def make_cert(cls, name, san):
        cnf, pem, key = (os.path.join(cls.tmp, f"{name}.{ext}") for ext in ("cnf", "pem", "key"))
        with open(cnf, "w") as f:
            f.write(CNF.format(san=san))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-config", cnf,
                        "-out", pem, "-keyout", key], check=True, capture_output=True)
        return pem, key

    def listen(self, address, port=0):
        sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET)
        self.addCleanup(sock.close)
        try:
            sock.bind((address, port))
        except OSError as e:
            self.skipTest(f"{address} is not available here: {e}")
        sock.listen(16)
        return sock

    def serve(self, address, pair, port=0):
        """Serve `pair` on the address and return the port."""
        sock = self.listen(address, port)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*pair)

        def loop():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(conn, server_side=True).close()
                except OSError:
                    conn.close()
        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    def check(self, host, port, *addresses, timeout=10.0):
        with addrinfo(*addresses, port=port), mock.patch.object(core, "RETRY_DELAYS", (0, 0)):
            return check_endpoint(Endpoint(host, port), Policy(timeout=timeout))

    def test_names_that_openssl_accepts(self):
        port = self.serve("127.0.0.1", self.good)
        for host in ("example.com", "example.com.", "EXAMPLE.com", "münchen.de", "127.0.0.1"):
            r = self.check(host, port, "127.0.0.1")
            self.assertEqual(r.status, "OK", (host, r.detail))

    def test_compressed_ipv6_address(self):
        r = self.check("::1", self.serve("::1", self.good), "::1")
        self.assertEqual(r.status, "OK", r.detail)

    def test_real_mismatch_is_reported(self):
        port = self.serve("127.0.0.1", self.other)
        for host in ("example.com", "münchen.de", "127.0.0.1"):
            r = self.check(host, port, "127.0.0.1")
            self.assertEqual(r.status, "HOSTNAME_MISMATCH", (host, r.detail))
            self.assertIn("other.example", r.detail)

    def test_wrong_certificate_on_the_second_address(self):
        port = self.serve("127.0.0.1", self.good)
        self.serve("127.0.0.2", self.other, port)
        r = self.check("example.com", port, "127.0.0.1", "127.0.0.2")
        self.assertEqual(r.status, "HOSTNAME_MISMATCH")
        self.assertTrue(r.detail.startswith("127.0.0.2: "), r.detail)

    def test_refused_address_next_to_a_good_one(self):
        port = self.serve("127.0.0.1", self.good)
        r = self.check("example.com", port, "127.0.0.2", "127.0.0.1")
        self.assertEqual(r.status, "OK")
        self.assertIn("no answer from 127.0.0.2: ConnectionRefusedError", r.detail)

    def test_total_time_does_not_grow_with_the_number_of_addresses(self):
        first = self.listen("127.0.0.1")  # accepts connections but never answers the TLS handshake
        port = first.getsockname()[1]
        addresses = [f"127.0.0.{n}" for n in range(1, 7)]
        for address in addresses[1:]:
            self.listen(address, port)
        start = time.monotonic()
        r = self.check("example.com", port, *addresses, timeout=0.5)
        self.assertLess(time.monotonic() - start, 3 * 0.5 + 1.0)
        self.assertEqual(r.status, "HANDSHAKE_ERROR")

    def test_untrusted_certificate_stays_visible_if_the_second_connection_fails(self):
        port = self.serve("127.0.0.1", self.other)
        real = core._peer_cert

        def once(endpoint, address, ctx, deadline, der):
            if der:
                raise TimeoutError("timed out")
            return real(endpoint, address, ctx, deadline, der)
        with mock.patch.object(core, "_peer_cert", once):
            r = self.check("example.com", port, "127.0.0.1")
        self.assertEqual(r.status, "HANDSHAKE_ERROR")
        self.assertIn("certificate verify failed", r.detail)


class Files(unittest.TestCase):
    def write(self, name, text, encoding="utf-8"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, name)
        with open(path, "w", encoding=encoding) as f:
            f.write(text)
        return path

    def assert_duplicate(self, name, text, key):
        with self.assertRaisesRegex(ConfigError, f"duplicate key '{key}'"):
            load_config(self.write(name, text))

    DUPLICATES = (("endpoints: [a.com]\ntimeout: 5\nendpoints: [b.com]\n", "endpoints"),
                  ("endpoints:\n  - host: a.com\n    port: 1\n    port: 2\n", "port"))

    def test_duplicate_keys_in_json(self):
        self.assert_duplicate("c.json", '{"endpoints": ["a.com"], "endpoints": ["b.com"]}', "endpoints")
        self.assert_duplicate("c.json", '{"endpoints": [{"host": "a.com", "host": "b.com"}]}', "host")

    def test_duplicate_keys_in_yaml_without_pyyaml(self):
        with mock.patch.dict(sys.modules, {"yaml": None}):
            for text, key in self.DUPLICATES:
                self.assert_duplicate("c.yml", text, key)

    @unittest.skipUnless(yaml, "needs PyYAML")
    def test_duplicate_keys_in_yaml_with_pyyaml(self):
        for text, key in self.DUPLICATES:
            self.assert_duplicate("c.yml", text, key)
        self.assert_duplicate("c.yml", "endpoints: [{host: a.com, 'host': b.com}]", "host")
        with self.assertRaisesRegex(ConfigError, "line 3: "):
            load_config(self.write("c.yml", self.DUPLICATES[0][0]))

    @unittest.skipUnless(yaml, "needs PyYAML")
    def test_anchors_and_merge_keys_still_work_with_pyyaml(self):
        text = ("endpoints:\n  - &base {host: a.com, port: 1}\n  - <<: *base\n    host: b.com\n  - *base\n")
        self.assertEqual(load_config(self.write("c.yml", text)),
                         {"endpoints": [{"host": "a.com", "port": 1}, {"host": "b.com", "port": 1},
                                        {"host": "a.com", "port": 1}]})
        self.assertEqual(load_config(self.write("c.yml", "")), {})

    def test_license_with_a_byte_order_mark(self):
        seed = bytes(range(1, 33))  # throwaway test key
        text = json.dumps(make_license("Acme", "pro", "2099-01-01", verifier=Ed25519Verifier(secret=seed)))
        with mock.patch.object(license_mod, "PUBLIC_KEY_HEX", _ed25519.public_key(seed).hex()):
            for source in (self.write("l.json", text), self.write("l.json", text, "utf-8-sig"), "\ufeff" + text):
                self.assertEqual(load_license(source).customer, "Acme")


class Packaging(unittest.TestCase):
    def test_license_metadata_is_an_spdx_string(self):
        """License tables and classifiers are deprecated and make newer setuptools warn, later fail."""
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn('\nlicense = "MIT"\n', text)
        self.assertNotIn("License ::", text)
        self.assertIn("setuptools>=77", text)


if __name__ == "__main__":
    unittest.main()
