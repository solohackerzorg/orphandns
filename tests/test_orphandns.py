"""Offline unit tests for OrphanDNS (no network needed)."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orphandns.checker import (NO_CNAME, POTENTIAL, VULNERABLE, Checker)
from orphandns.discovery import parse_crtsh, parse_hackertarget
from orphandns.dns import DNSAnswer, build_query, parse_response
from orphandns.fingerprints import match_body, match_service
from orphandns.inputs import (clean_hostname, dedupe, load_directory,
                              parse_host_lines)
from orphandns.net import (Fetcher, ProxyPool, UserAgentSwitcher,
                           load_proxies, normalise_proxy)
from orphandns.report import write_report


class TestInputs(unittest.TestCase):
    def test_clean_hostname(self):
        self.assertEqual(clean_hostname("https://WWW.Example.com/path"), "www.example.com")
        self.assertEqual(clean_hostname("*.api.example.com."), "api.example.com")
        self.assertEqual(clean_hostname("dev.example.com:8080"), "dev.example.com")
        self.assertIsNone(clean_hostname("# comment"))
        self.assertIsNone(clean_hostname("1.2.3.4"))
        self.assertIsNone(clean_hostname("not a host!!"))

    def test_parse_and_dedupe(self):
        hosts = parse_host_lines([
            "a.example.com", "A.example.com", "b.example.com, c.example.com",
            "# note", ""])
        self.assertEqual(hosts, ["a.example.com", "b.example.com", "c.example.com"])
        self.assertEqual(dedupe(["x.example.com", "x.example.com"]),
                         ["x.example.com"])

    def test_directory_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "one.txt").write_text("a.example.com\nb.example.com\n")
            Path(tmp, "two.txt").write_text("b.example.com\nc.example.com\n")
            Path(tmp, "ignore.md").write_text("d.example.com\n")
            hosts, files = load_directory(tmp)
            self.assertEqual(len(files), 2)
            self.assertEqual(hosts, ["a.example.com", "b.example.com",
                                     "c.example.com"])


class TestFingerprints(unittest.TestCase):
    def test_match_service(self):
        self.assertEqual(match_service("user.github.io").service, "GitHub Pages")
        self.assertEqual(match_service("myapp.herokuapp.com").service, "Heroku")
        self.assertEqual(
            match_service("bucket.s3-website-us-east-1.amazonaws.com").service,
            "AWS S3")
        self.assertIsNone(match_service("example.com"))
        self.assertIsNone(match_service("notgithub.io.evil.com"))

    def test_match_body(self):
        fp = match_service("user.github.io")
        self.assertTrue(match_body(fp, "There isn't a GitHub Pages site here."))
        self.assertIsNone(match_body(fp, "Welcome to my real site"))


class TestNet(unittest.TestCase):
    def test_ua_switcher_rotates(self):
        switcher = UserAgentSwitcher(seed=7)
        seen = {switcher.next() for _ in range(30)}
        self.assertGreater(len(seen), 3)
        pinned = UserAgentSwitcher(fixed="MyAgent/1.0")
        self.assertEqual(pinned.next(), "MyAgent/1.0")

    def test_proxy_normalise_and_pool(self):
        self.assertEqual(normalise_proxy("1.2.3.4:8080"), "http://1.2.3.4:8080")
        self.assertIsNone(normalise_proxy("socks5://1.2.3.4:1080"))
        pool = ProxyPool(["http://a:1", "http://b:2"])
        first = pool.next()
        pool.bench(first)
        self.assertNotEqual(pool.next(), first)
        pool.bench(pool.healthy[0])
        self.assertIsNone(pool.next())  # all benched -> direct fallback

    def test_load_proxies_optional(self):
        self.assertEqual(load_proxies(None, []), [])
        self.assertEqual(load_proxies(None, ["1.2.3.4:8080"]),
                         ["http://1.2.3.4:8080"])

    def test_fetcher_without_proxy_goes_direct(self):
        fetcher = Fetcher()
        self.assertEqual(len(fetcher.proxies), 0)


class TestDNS(unittest.TestCase):
    def test_build_query(self):
        packet, txid = build_query("www.example.com", 5, txid=0x1234)
        self.assertEqual(packet[:2], struct.pack(">H", 0x1234))
        self.assertIn(b"\x03www\x07example\x03com\x00", packet)

    def test_parse_cname_response(self):
        # Header + question + one CNAME answer using compression pointer.
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = b"\x03www\x07example\x03com\x00" + struct.pack(">HH", 5, 1)
        answer = (b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 300, 13)
                  + b"\x04user\x06github\x02io\x00")
        parsed = parse_response(header + question + answer, "www.example.com")
        self.assertEqual(parsed.cnames, ["user.github.io"])
        self.assertEqual(parsed.rcode, 0)

    def test_parse_nxdomain(self):
        header = struct.pack(">HHHHHH", 1, 0x8183, 1, 0, 0, 0)
        question = b"\x03www\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
        parsed = parse_response(header + question, "www.example.com")
        self.assertTrue(parsed.nxdomain)


class FakeResolver:
    def __init__(self, chain, nxdomain=False):
        self._chain = chain
        self._nx = nxdomain

    def cname_chain(self, host):
        return list(self._chain), DNSAnswer(host, 5)

    def resolves(self, name):
        return DNSAnswer(name, 1, rcode=3 if self._nx else 0,
                         addresses=[] if self._nx else ["1.2.3.4"])


class FakeFetcher:
    def __init__(self, body):
        self.body = body

    def fetch(self, url):
        from orphandns.net import FetchResult
        return FetchResult(url=url, status=404, body=self.body, final_url=url)


class TestChecker(unittest.TestCase):
    def test_vulnerable_fingerprint(self):
        checker = Checker(
            resolver=FakeResolver(["user.github.io"]),
            fetcher=FakeFetcher("There isn't a GitHub Pages site here."))
        result = checker.check("www.example.com")
        self.assertEqual(result.status, VULNERABLE)
        self.assertEqual(result.service, "GitHub Pages")

    def test_potential_without_fingerprint(self):
        checker = Checker(resolver=FakeResolver(["user.github.io"]),
                          fetcher=FakeFetcher("real site"))
        self.assertEqual(checker.check("www.example.com").status, POTENTIAL)

    def test_no_cname(self):
        checker = Checker(resolver=FakeResolver([]),
                          fetcher=FakeFetcher(""))
        self.assertEqual(checker.check("www.example.com").status, NO_CNAME)

    def test_dangling_unknown_service(self):
        checker = Checker(resolver=FakeResolver(["gone.example.net"], True),
                          fetcher=FakeFetcher(""))
        self.assertEqual(checker.check("www.example.com").status, POTENTIAL)


class TestDiscoveryParsers(unittest.TestCase):
    def test_crtsh(self):
        body = json.dumps([
            {"name_value": "a.example.com\n*.b.example.com",
             "common_name": "example.com"},
            {"name_value": "other.org", "common_name": "other.org"}])
        self.assertEqual(parse_crtsh(body, "example.com"),
                         ["a.example.com", "b.example.com", "example.com"])

    def test_hackertarget(self):
        body = "a.example.com,1.2.3.4\nb.example.com,5.6.7.8\n"
        self.assertEqual(parse_hackertarget(body, "example.com"),
                         ["a.example.com", "b.example.com"])


class TestReport(unittest.TestCase):
    def test_json_report(self):
        checker = Checker(
            resolver=FakeResolver(["user.github.io"]),
            fetcher=FakeFetcher("There isn't a GitHub Pages site here."))
        results = [checker.check("www.example.com")]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            write_report(results, out, target="example.com")
            payload = json.loads(out.read_text())
            self.assertEqual(payload["tool"], "OrphanDNS")
            self.assertEqual(payload["summary"]["VULNERABLE"], 1)
            csv_out = Path(tmp) / "report.csv"
            write_report(results, csv_out)
            self.assertIn("www.example.com", csv_out.read_text())


if __name__ == "__main__":
    unittest.main()


class TestCycle1Regressions(unittest.TestCase):
    def test_comment_lines_do_not_leak_hosts(self):
        hosts = parse_host_lines([
            "# old.example.com removed",
            "a.example.com # b.example.com note",
            "c.example.com",
        ])
        self.assertEqual(hosts, ["a.example.com", "c.example.com"])

    def test_ngrok_wildcard_signature_matches_real_body(self):
        fp = match_service("abc123.ngrok.io")
        self.assertTrue(match_body(fp, "Tunnel abc123.ngrok.io not found"))

    def test_s3_suffix_does_not_match_unrelated_amazonaws(self):
        self.assertIsNone(
            match_service("ec2-1-2-3-4.compute-1.amazonaws.com"))
        self.assertIsNone(match_service("nots3-websiteevil.example.com"))
        self.assertEqual(
            match_service("bucket.s3-website-us-east-1.amazonaws.com").service,
            "AWS S3")

    def test_truncated_a_record_does_not_crash(self):
        header = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
        question = b"\x03www\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + b"\x01\x02"
        parsed = parse_response(header + question + answer, "www.example.com")
        self.assertTrue(parsed.error)
        self.assertEqual(parsed.addresses, [])

    def test_mismatched_txid_and_truncation_flag_rejected(self):
        header = struct.pack(">HHHHHH", 0x9999, 0x8180, 1, 0, 0, 0)
        question = b"\x03www\x07example\x03com\x00" + struct.pack(">HH", 5, 1)
        parsed = parse_response(header + question, "www.example.com",
                                expected_txid=0x1234)
        self.assertTrue(parsed.error)
        header_tc = struct.pack(">HHHHHH", 0x1234, 0x8380, 1, 0, 0, 0)
        parsed_tc = parse_response(header_tc + question, "www.example.com",
                                   expected_txid=0x1234)
        self.assertTrue(parsed_tc.error)

    def test_servfail_is_error_not_no_cname_or_safe(self):
        from orphandns.checker import ERROR

        class ServFailResolver:
            def cname_chain(self, host):
                return [], DNSAnswer(host, 5, rcode=2)

            def resolves(self, name):
                return DNSAnswer(name, 1, rcode=2)

        checker = Checker(resolver=ServFailResolver(),
                          fetcher=FakeFetcher(""))
        self.assertEqual(checker.check("www.example.com").status, ERROR)

        class ServFailTarget:
            def cname_chain(self, host):
                return ["gone.example.net"], DNSAnswer(host, 5)

            def resolves(self, name):
                return DNSAnswer(name, 1, rcode=2)

        checker = Checker(resolver=ServFailTarget(),
                          fetcher=FakeFetcher(""))
        self.assertEqual(checker.check("www.example.com").status, ERROR)

    def test_proxy_credentials_redacted_in_report_dict(self):
        from orphandns.checker import CheckResult
        result = CheckResult(
            host="a.example.com",
            proxy_used="http://user:secretpass@1.2.3.4:8080")
        self.assertNotIn("secretpass", result.to_dict()["proxy_used"])
        self.assertIn("1.2.3.4:8080", result.to_dict()["proxy_used"])

    def test_proxy_validation_rejects_garbage(self):
        self.assertIsNone(normalise_proxy("http://"))
        self.assertIsNone(normalise_proxy("http://host:notaport"))
        self.assertIsNone(normalise_proxy("just-a-word"))
        self.assertEqual(normalise_proxy("user:pass@1.2.3.4:8080"),
                         "http://user:pass@1.2.3.4:8080")

    def test_csv_formula_injection_neutralised(self):
        from orphandns.checker import CheckResult
        results = [CheckResult(host="a.example.com", status=POTENTIAL,
                               detail="=2+5+cmd|' /C calc'!A0")]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.csv"
            write_report(results, out)
            text = out.read_text()
            self.assertNotIn(",=2+5", text)
            self.assertIn("'=2+5", text)


class TestTakeoverWatchV2(unittest.TestCase):
    def test_confidence_claimability_and_evidence(self):
        checker = Checker(
            resolver=FakeResolver(["user.github.io"]),
            fetcher=FakeFetcher("There isn't a GitHub Pages site here."))
        result = checker.check("www.example.com")
        self.assertEqual(result.confidence, 95)
        self.assertEqual(result.risk, "critical")
        self.assertEqual(result.claimability, "likely-claimable")
        self.assertTrue(result.evidence)
        self.assertIn("never registers", result.claim_guidance)

    def test_watch_diff_detects_escalation_and_new_host(self):
        from orphandns.checker import CheckResult
        from orphandns.watch import diff_results, snapshot
        before = [CheckResult(host="a.example.com", status="NO_CNAME")]
        after = [CheckResult(host="a.example.com", status=VULNERABLE,
                             service="GitHub Pages", confidence=95),
                 CheckResult(host="b.example.com", status=POTENTIAL, confidence=45)]
        changes = diff_results(after, snapshot(before, "example.com"))
        kinds = {c["host"]: c["kind"] for c in changes}
        self.assertEqual(kinds["a.example.com"], "escalated")
        self.assertEqual(kinds["b.example.com"], "new-host")

    def test_sarif_html_markdown_reports(self):
        checker = Checker(
            resolver=FakeResolver(["user.github.io"]),
            fetcher=FakeFetcher("There isn't a GitHub Pages site here."))
        results = [checker.check("www.example.com")]
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("report.sarif", "report.html", "report.md"):
                out = Path(tmp) / name
                write_report(results, out, target="example.com")
                self.assertIn("www.example.com", out.read_text())
            sarif = json.loads((Path(tmp) / "report.sarif").read_text())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")

    def test_fingerprint_catalog_expanded(self):
        from orphandns.fingerprints import FINGERPRINTS, fingerprint_catalog
        self.assertGreaterEqual(len(FINGERPRINTS), 79)
        self.assertEqual(match_service("app.onrender.com").service, "Render")
        self.assertTrue(all(item["remediation"] for item in fingerprint_catalog()))
