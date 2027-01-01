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


class TestCycle9Regressions(unittest.TestCase):
    def test_unrelated_answer_records_ignored(self):
        header = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
        question = b"\x03www\x07example\x03com\x00" + struct.pack(">HH", 5, 1)
        answer = (b"\x05other\x03net\x00" + struct.pack(">HHIH", 5, 1, 300, 13)
                  + b"\x04user\x06github\x02io\x00")
        parsed = parse_response(header + question + answer, "www.example.com")
        self.assertEqual(parsed.cnames, [])
        wrong_q = b"\x05other\x03net\x00" + struct.pack(">HH", 5, 1)
        parsed = parse_response(header + wrong_q + answer, "www.example.com")
        self.assertTrue(parsed.error)

    def test_generic_signature_is_potential_not_vulnerable(self):
        checker = Checker(resolver=FakeResolver(["app.fly.dev"]),
                          fetcher=FakeFetcher("<h1>404 Not Found</h1>"))
        result = checker.check("www.example.com")
        self.assertEqual(result.status, POTENTIAL)
        self.assertEqual(result.weak_fingerprint, "404 Not Found")
        self.assertEqual(result.confidence, 60)

    def test_s3_regional_endpoints_match(self):
        for target in ("bucket.s3.us-east-1.amazonaws.com",
                       "bucket.s3-eu-west-1.amazonaws.com",
                       "bucket.s3.dualstack.ap-south-1.amazonaws.com"):
            self.assertEqual(match_service(target).service, "AWS S3", target)
        self.assertIsNone(
            match_service("bucket.s3.us-east-1.amazonaws.com.evil.com"))

    def test_nodata_target_is_potential(self):
        class NoData(FakeResolver):
            def resolves(self, name):
                return DNSAnswer(name, 1, rcode=0, addresses=[])
        checker = Checker(resolver=NoData(["gone.example.net"]),
                          fetcher=FakeFetcher(""))
        self.assertEqual(checker.check("www.example.com").status, POTENTIAL)

    def test_incomplete_chain_is_error(self):
        from orphandns.checker import ERROR
        from orphandns.dns import DNSResolver
        resolver = DNSResolver(servers=(), doh_fallback=False)
        answers = {"a.example.com": DNSAnswer("a", 5, cnames=["b.example.com"]),
                   "b.example.com": DNSAnswer("b", 5, cnames=["a.example.com"])}
        resolver.query = lambda name, qtype=5: answers[name]
        chain, final = resolver.cname_chain("a.example.com")
        self.assertIn("loop", final.error)

        class BrokenChain(FakeResolver):
            def cname_chain(self, host):
                return ["x.example.net"], DNSAnswer(host, 5, error="timeout")
        checker = Checker(resolver=BrokenChain([]), fetcher=FakeFetcher(""))
        self.assertEqual(checker.check("www.example.com").status, ERROR)

    def test_redirect_away_fingerprint_downgraded(self):
        class RedirectFetcher:
            def fetch(self, url):
                from orphandns.net import FetchResult
                return FetchResult(
                    url=url, status=404,
                    body="There isn't a GitHub Pages site here.",
                    final_url="https://unrelated.example.org/")
        checker = Checker(resolver=FakeResolver(["user.github.io"]),
                          fetcher=RedirectFetcher())
        self.assertEqual(checker.check("www.example.com").status, POTENTIAL)

    def test_redirect_to_non_public_blocked(self):
        from orphandns.net import _SafeRedirectHandler
        import urllib.error
        handler = _SafeRedirectHandler(allow_non_public=False)
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(None, None, 302, "", {},
                                     "http://169.254.169.254/latest/")

    def test_inputs_and_discovery_boundaries(self):
        from orphandns.discovery import parse_rapiddns
        self.assertIsNone(clean_hostname("**..example.com"))
        self.assertIsNone(clean_hostname("*example.com"))
        self.assertEqual(
            parse_rapiddns("a.example.com.evil.com b.example.com",
                           "example.com"),
            ["b.example.com"])

    def test_state_validation_and_atomic_save(self):
        from orphandns.checker import CheckResult
        from orphandns.watch import load_state, save_state
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            for payload in ("[1,2]", '{"results":[1]}', '{"results":"x"}'):
                bad.write_text(payload)
                with self.assertRaises(ValueError):
                    load_state(bad)
            state = Path(tmp) / "state.json"
            save_state([CheckResult(host="a.example.com", status=NO_CNAME)],
                       state)
            self.assertIn("a.example.com", load_state(state)["results"])
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_report_escaping_and_redaction(self):
        from orphandns.checker import CheckResult
        from orphandns.net import normalise_proxy, redact_proxy
        result = CheckResult(
            host="a.example.com", status=POTENTIAL,
            detail="x | y\n## injected",
            final_url="https://user:secret@x.example.com/")
        self.assertNotIn("secret", result.to_dict()["final_url"])
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "r.md"
            write_report([result], md)
            self.assertNotIn("\n## injected", md.read_text())
            csv_out = Path(tmp) / "r.csv"
            write_report([CheckResult(host="a.example.com", status=POTENTIAL,
                                      detail="  =2+5")], csv_out)
            self.assertIn("'  =2+5", csv_out.read_text())
        self.assertEqual(redact_proxy("http://user:pass@host:notaport"),
                         "<redacted proxy>")
        self.assertIsNone(normalise_proxy("http://1.2.3.4:8080?x=1"))


class TestCycle16Regressions(unittest.TestCase):
    def _chain_resolver(self, mapping):
        from orphandns.dns import DNSResolver
        resolver = DNSResolver(servers=(), doh_fallback=False)
        resolver.query = lambda name, qtype=5: mapping.get(
            name, DNSAnswer(name, qtype))
        return resolver

    def test_eight_hop_chain_terminates_nine_is_too_long(self):
        names = [f"h{i}.example.com" for i in range(11)]
        mapping = {names[i]: DNSAnswer(names[i], 5, cnames=[names[i + 1]])
                   for i in range(10)}
        chain, final = self._chain_resolver(mapping).cname_chain(names[0])
        # 10 hops available but cap is 8: too long, not a loop.
        self.assertEqual(len(chain), 8)
        self.assertIn("longer than 8 hops", final.error)
        # Exactly 8 hops then termination succeeds.
        mapping8 = {names[i]: DNSAnswer(names[i], 5, cnames=[names[i + 1]])
                    for i in range(8)}
        chain, final = self._chain_resolver(mapping8).cname_chain(names[0])
        self.assertEqual(chain, names[1:9])
        self.assertIsNone(final.error)

    def test_s3_label_prefix_requires_amazonaws(self):
        self.assertIsNone(
            match_service("x.s3-website-us-east-1.evil.com"))
        self.assertEqual(
            match_service("bucket.s3-website-us-east-1.amazonaws.com").service,
            "AWS S3")

    def test_redirect_to_other_tenant_downgraded_www_kept(self):
        class FetcherTo:
            def __init__(self, final_url):
                self.final_url = final_url

            def fetch(self, url):
                from orphandns.net import FetchResult
                return FetchResult(
                    url=url, status=404,
                    body="There isn't a GitHub Pages site here.",
                    final_url=self.final_url)

        other = Checker(resolver=FakeResolver(["user.github.io"]),
                        fetcher=FetcherTo("https://otheruser.github.io/"))
        self.assertEqual(other.check("www.example.com").status, POTENTIAL)
        child = Checker(resolver=FakeResolver(["user.github.io"]),
                        fetcher=FetcherTo("https://sub.www.example.com/"))
        self.assertEqual(child.check("www.example.com").status, POTENTIAL)
        www = Checker(resolver=FakeResolver(["user.github.io"]),
                      fetcher=FetcherTo("https://example.com/"))
        self.assertEqual(www.check("www.example.com").status, VULNERABLE)
        exact = Checker(resolver=FakeResolver(["user.github.io"]),
                        fetcher=FetcherTo("https://user.github.io/"))
        self.assertEqual(exact.check("www.example.com").status, VULNERABLE)

    def test_doh_answers_validated_by_owner(self):
        import io
        from unittest import mock
        from orphandns.dns import DNSResolver
        payload = {"Status": 0, "Answer": [
            {"name": "other.net.", "type": 5, "data": "user.github.io."},
            {"name": "www.example.com.", "type": 5,
             "data": "real.example.net."},
            {"name": "real.example.net.", "type": 1, "data": "1.2.3.4"},
            {"name": "real.example.net.", "type": 1, "data": "1.2.3.4"},
            {"name": "evil.net.", "type": 1, "data": "5.6.7.8"},
        ]}
        resolver = DNSResolver(servers=(), doh_fallback=True)
        with mock.patch("urllib.request.urlopen",
                        return_value=io.BytesIO(json.dumps(payload).encode())):
            answer = resolver._query_doh("www.example.com", 5)
        self.assertEqual(answer.cnames, ["real.example.net"])
        self.assertEqual(answer.addresses, ["1.2.3.4"])

    def test_private_http_blocked_by_default_allowed_with_flag(self):
        from unittest import mock
        import orphandns.net as net
        private = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with mock.patch.object(net.socket, "getaddrinfo",
                               return_value=private):
            blocked = Fetcher().fetch("https://internal.example.com/")
            self.assertTrue(blocked.error)
            self.assertIn("non-public", blocked.error)
            literal = Fetcher().fetch("http://169.254.169.254/")
            self.assertIn("non-public", literal.error)
        handler = net._SafeRedirectHandler(allow_non_public=False)
        import urllib.error
        with mock.patch.object(net.socket, "getaddrinfo",
                               return_value=private):
            with self.assertRaises(urllib.error.URLError):
                handler.redirect_request(
                    None, None, 302, "", {},
                    "https://internal.example.com/")
        # The escape hatch reaches the opener (which then fails offline
        # for a different reason, or is mocked away entirely).
        fetcher = Fetcher(allow_private_http=True)
        with mock.patch.object(
                Fetcher, "_open_once",
                return_value=net.FetchResult(url="x", status=200)):
            self.assertEqual(
                fetcher.fetch("http://127.0.0.1/").status, 200)

    def test_baseline_terminal_escapes_stripped(self):
        from orphandns.watch import load_state
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_text(json.dumps({"results": {
                "a.example.com\x1b[31m": {
                    "host": "a.example.com\x1b[31m",
                    "status": "POTENTIAL\x1b[2J",
                    "service": "GitHub\x07Pages"}}}))
            state = load_state(path)
            blob = json.dumps(state)
            self.assertNotIn("\x1b", blob)
            self.assertNotIn("\x07", blob)

    def test_watch_later_runs_diff_against_state(self):
        from unittest import mock
        import orphandns.cli as cli
        seen = []

        def fake_run(args):
            seen.append(args.baseline)
            return 0

        with mock.patch.object(cli, "run", fake_run), \
                mock.patch.object(cli.time, "sleep", lambda s: None):
            code = cli.main(["example.com", "--baseline", "old.json",
                             "--state", "state.json", "--watch-runs", "3",
                             "--watch-interval", "0"])
        self.assertEqual(code, 0)
        self.assertEqual(seen, ["old.json", "state.json", "state.json"])

    def test_non_finite_and_empty_inputs_rejected(self):
        from orphandns.cli import build_parser
        parser = build_parser()
        for argv in (["example.com", "--timeout", "nan"],
                     ["example.com", "--timeout", "inf"],
                     ["example.com", "--delay", "inf"],
                     ["example.com", "--watch-interval", "nan"],
                     ["example.com", "--dns-server", ""],
                     ["example.com", "--dns-server", "  "]):
            with self.assertRaises(SystemExit, msg=str(argv)):
                parser.parse_args(argv)

    def test_fail_on_error_threshold(self):
        from orphandns.cli import _fail_threshold, build_parser
        args = build_parser().parse_args(
            ["example.com", "--fail-on", "error"])
        self.assertEqual(args.fail_on, "error")
        self.assertIn("ERROR", _fail_threshold("error"))
        self.assertIn(VULNERABLE, _fail_threshold("error"))
        self.assertNotIn("ERROR", _fail_threshold("vulnerable"))
        self.assertTrue(build_parser().parse_args(
            ["example.com", "--allow-private-http"]).allow_private_http)

    def test_resolves_follows_cname_in_a_answer(self):
        from orphandns.dns import DNSResolver
        resolver = DNSResolver(servers=(), doh_fallback=False)
        answers = {
            ("target.example.net", 1): DNSAnswer(
                "target.example.net", 1, cnames=["real.example.net"]),
            ("real.example.net", 1): DNSAnswer(
                "real.example.net", 1, addresses=["1.2.3.4"]),
        }
        resolver.query = lambda name, qtype=5: answers[(name, qtype)]
        self.assertEqual(
            resolver.resolves("target.example.net").addresses, ["1.2.3.4"])

    def test_discovery_and_input_guards(self):
        from orphandns.discovery import parse_certspotter, parse_urlscan
        from orphandns.inputs import belongs_to
        self.assertEqual(parse_urlscan(json.dumps(
            {"results": [{"page": "oops"},
                         {"page": {"domain": "a.example.com"}}]}),
            "example.com"), ["a.example.com"])
        self.assertEqual(parse_certspotter(json.dumps(
            [{"dns_names": "a.example.com"}, {"dns_names": 42},
             {"dns_names": ["b.example.com"]}]), "example.com"),
            ["a.example.com", "b.example.com"])
        self.assertEqual(clean_hostname("_dmarc.example.com"),
                         "_dmarc.example.com")
        self.assertIsNone(clean_hostname("example._com"))
        self.assertTrue(belongs_to("www.xn--mnchen-3ya.de", "münchen.de"))

    def test_report_sarif_uri_csv_weak_and_md_escapes(self):
        from orphandns.checker import CheckResult
        result = CheckResult(
            host="a.example.com", status=POTENTIAL,
            weak_fingerprint="404 Not Found",
            evidence=["Generic fingerprint matched"],
            claim_guidance="verify", detail="# heading `code`")
        with tempfile.TemporaryDirectory() as tmp:
            sarif = Path(tmp) / "r.sarif"
            write_report([result], sarif)
            uri = json.loads(sarif.read_text())["runs"][0]["results"][0][
                "locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, "https://a.example.com/")
            csv_out = Path(tmp) / "r.csv"
            write_report([result], csv_out)
            text = csv_out.read_text()
            self.assertIn("weak_fingerprint", text)
            self.assertIn("404 Not Found", text)
            md = Path(tmp) / "r.md"
            write_report([result], md, target="#evil`x")
            md_text = md.read_text()
            self.assertIn("\\# heading \\`code\\`", md_text)
            self.assertIn("Target: \\#evil\\`x", md_text)

    def test_ngrok_wildcard_bounded(self):
        fp = match_service("abc123.ngrok.io")
        self.assertTrue(match_body(fp, "Tunnel abc123.ngrok.io not found"))
        long_body = "Tunnel " + ("x" * 600) + " not found"
        self.assertIsNone(match_body(fp, long_body))

    def test_threaded_delay_staggers_starts(self):
        import time as time_module
        checker = Checker(resolver=FakeResolver([]),
                          fetcher=FakeFetcher(""))
        start = time_module.monotonic()
        checker.check_many(
            ["a.example.com", "b.example.com", "c.example.com"],
            threads=3, delay=0.05)
        self.assertGreaterEqual(time_module.monotonic() - start, 0.09)


if __name__ == "__main__":
    unittest.main()
