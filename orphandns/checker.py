"""Takeover checking: CNAME chain + dangling target + fingerprint."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Callable

from .dns import DNSResolver
from .fingerprints import match_body, match_service, match_weak_body
from .claim import assess_claimability
from .net import Fetcher, redact_proxy, redact_url

VULNERABLE = "VULNERABLE"
POTENTIAL = "POTENTIAL"
NOT_VULNERABLE = "NOT_VULNERABLE"
NO_CNAME = "NO_CNAME"
ERROR = "ERROR"

STATUS_ORDER = {VULNERABLE: 0, POTENTIAL: 1, ERROR: 2,
                NOT_VULNERABLE: 3, NO_CNAME: 4}


@dataclass
class CheckResult:
    host: str
    status: str = ERROR
    cname_chain: list[str] = field(default_factory=list)
    service: str | None = None
    http_status: int | None = None
    final_url: str | None = None
    fingerprint: str | None = None
    weak_fingerprint: str | None = None
    http_error: bool = False
    target_nxdomain: bool = False
    detail: str = ""
    proxy_used: str | None = None
    confidence: int = 0
    risk: str = "unknown"
    claimability: str = "unknown"
    claim_guidance: str = ""
    remediation: str = ""
    evidence: list[str] = field(default_factory=list)
    checked_at: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        # Never write proxy credentials into a report file.
        data["proxy_used"] = redact_proxy(data.get("proxy_used"))
        data["final_url"] = redact_url(data.get("final_url"))
        return data


class Checker:
    def __init__(self, resolver: DNSResolver | None = None,
                 fetcher: Fetcher | None = None, check_http: bool = True):
        self.resolver = resolver or DNSResolver()
        self.fetcher = fetcher or Fetcher()
        self.check_http = check_http

    def check(self, host: str) -> CheckResult:
        result = CheckResult(host=host)
        chain, final = self.resolver.cname_chain(host)
        result.cname_chain = chain
        if final.error:
            result.status = ERROR
            # An incomplete chain (loop, too long, mid-chain DNS failure)
            # is unknown even when some hops were seen.
            result.detail = final.error
            self._score(result, match_service(chain[-1]) if chain else None)
            return result
        if not chain:
            if final.rcode not in (0, 3):
                # SERVFAIL / REFUSED / ... is a DNS failure, not evidence
                # that the host has no CNAME.
                result.status = ERROR
                result.detail = (f"DNS query failed ({final.rcode_name}); "
                                 "verdict unknown, retry later")
                self._score(result, None)
                return result
            result.status = NO_CNAME
            result.detail = ("host does not resolve (NXDOMAIN)"
                             if final.nxdomain else "no CNAME record")
            self._score(result, None)
            return result

        if final.rcode not in (0, 3):
            result.status = ERROR
            result.detail = (f"DNS query failed mid-chain ({final.rcode_name}); "
                             "verdict unknown, retry later")
            self._score(result, match_service(chain[-1]))
            return result
        target = chain[-1]
        fp = match_service(target) or next(
            (match_service(hop) for hop in chain if match_service(hop)), None)
        if fp:
            result.service = fp.service

        target_answer = self.resolver.resolves(target)
        result.target_nxdomain = target_answer.nxdomain
        target_dns_error = bool(target_answer.error) or \
            target_answer.rcode not in (0, 3)

        if self.check_http:
            fetch = self._fetch_host(host)
            result.http_status = fetch.status
            result.final_url = fetch.final_url
            result.proxy_used = fetch.proxy_used
            result.http_error = bool(fetch.error)
            if fp:
                result.fingerprint = match_body(fp, fetch.body)
                result.weak_fingerprint = match_weak_body(fp, fetch.body)
                if result.fingerprint and not self._same_site(
                        host, target, fp, fetch.final_url):
                    # The fingerprint page was served after a redirect to an
                    # unrelated host; that proves nothing about this CNAME.
                    result.weak_fingerprint = result.fingerprint
                    result.fingerprint = None

        if fp and result.fingerprint:
            result.status = VULNERABLE
            result.detail = (f"CNAME points to unclaimed {fp.service} "
                             f"resource ({target}); fingerprint matched")
        elif fp and fp.nxdomain_vulnerable and result.target_nxdomain:
            result.status = VULNERABLE
            result.detail = (f"CNAME target {target} is NXDOMAIN on "
                             f"{fp.service}; dangling record")
        elif fp:
            result.status = POTENTIAL
            result.detail = (f"CNAME points to {fp.service} ({target}) but "
                             "no unclaimed fingerprint seen; verify manually")
            if result.weak_fingerprint:
                result.detail += ("; only a generic fingerprint matched "
                                  f"({result.weak_fingerprint})")
            if result.target_nxdomain:
                result.detail += "; target is NXDOMAIN"
            if target_dns_error:
                result.detail += "; target DNS lookup failed, retry later"
        elif target_dns_error:
            # A failed lookup must never be reported as "resolves normally".
            result.status = ERROR
            result.detail = (f"CNAME target {target} could not be resolved "
                             f"({target_answer.error or target_answer.rcode_name}); "
                             "verdict unknown, retry later")
        elif result.target_nxdomain:
            result.status = POTENTIAL
            result.detail = (f"CNAME target {target} is NXDOMAIN "
                             "(dangling record, unknown service)")
        elif not target_answer.addresses:
            # NODATA: the name exists but has no A/AAAA address, so nothing
            # is actually served there. Never call that "resolves normally".
            result.status = POTENTIAL
            result.detail = (f"CNAME target {target} has no A or AAAA "
                             "address (dangling record, unknown service)")
        else:
            result.status = NOT_VULNERABLE
            result.detail = f"CNAME target {target} resolves normally"
            if result.http_error:
                result.detail += "; HTTP check failed, fingerprint unknown"
        self._score(result, fp)
        return result

    @staticmethod
    def _score(result, fp):
        from datetime import datetime, timezone
        result.checked_at = datetime.now(timezone.utc).isoformat()
        result.evidence = []
        if result.cname_chain:
            result.evidence.append("CNAME chain: " + " -> ".join(result.cname_chain))
        if result.service:
            result.evidence.append(f"Known takeover-prone service: {result.service}")
        if result.target_nxdomain:
            result.evidence.append("CNAME target returned NXDOMAIN")
        if result.fingerprint:
            result.evidence.append(f"Unclaimed-resource fingerprint matched: {result.fingerprint}")
        if result.weak_fingerprint:
            result.evidence.append(
                f"Generic fingerprint matched (weak evidence): {result.weak_fingerprint}")
        if result.http_error:
            result.evidence.append("HTTP check failed; no fingerprint evidence")
        if result.http_status:
            result.evidence.append(f"HTTP status: {result.http_status}")
        if result.status == VULNERABLE and result.fingerprint:
            result.confidence, result.risk = 95, "critical"
        elif result.status == VULNERABLE:
            result.confidence, result.risk = 85, "high"
        elif result.status == POTENTIAL and result.target_nxdomain:
            result.confidence, result.risk = 65, "medium"
        elif result.status == POTENTIAL and result.weak_fingerprint:
            result.confidence, result.risk = 60, "medium"
        elif result.status == POTENTIAL:
            result.confidence, result.risk = 45, "medium"
        elif result.status == ERROR:
            result.confidence, result.risk = 10, "unknown"
        elif result.status == NOT_VULNERABLE and result.http_error:
            result.confidence, result.risk = 55, "low"
        elif result.status == NOT_VULNERABLE:
            result.confidence, result.risk = 80, "low"
        else:
            result.confidence, result.risk = 70, "low"
        result.claimability, result.claim_guidance = assess_claimability(
            result.status, result.service, result.fingerprint,
            result.target_nxdomain, fp.claimable if fp else None)
        result.remediation = (fp.remediation if fp else
            "Remove the dangling DNS record or point it at a resource you control.")

    @staticmethod
    def _same_site(host: str, target: str, fp, final_url: str | None) -> bool:
        # A fingerprint only proves something about this CNAME when the
        # page was served by the checked host or the exact CNAME target
        # (or a www variant of either). A redirect to another tenant of
        # the same service, e.g. otheruser.github.io, proves nothing
        # about user.github.io and must downgrade to weak evidence.
        if not final_url:
            return True
        from urllib.parse import urlparse
        final_host = (urlparse(final_url).hostname or "").lower().rstrip(".")
        if not final_host:
            return True
        allowed = set()
        for name in (host, target):
            name = (name or "").lower().rstrip(".")
            if name:
                allowed.add(name)
                allowed.add("www." + name)
                if name.startswith("www."):
                    allowed.add(name[4:])
        return final_host in allowed

    def _fetch_host(self, host: str):
        fetch = self.fetcher.fetch(f"https://{host}/")
        if fetch.error:
            fetch = self.fetcher.fetch(f"http://{host}/")
        return fetch

    def check_many(self, hosts: list[str], threads: int = 20,
                   delay: float = 0.0,
                   on_result: Callable[[CheckResult, int, int], None] | None = None,
                   ) -> list[CheckResult]:
        results: list[CheckResult] = []
        total = len(hosts)
        if threads <= 1 or total <= 1:
            for index, host in enumerate(hosts, 1):
                result = self.check(host)
                results.append(result)
                if on_result:
                    on_result(result, index, total)
                if delay:
                    time.sleep(delay)
        else:
            with ThreadPoolExecutor(max_workers=threads) as pool:
                # Honour --delay as a start-rate limit in threaded mode
                # too: stagger submissions, checks still run in parallel.
                futures = {}
                for index, host in enumerate(hosts):
                    if delay and index:
                        time.sleep(delay)
                    futures[pool.submit(self.check, host)] = host
                done = 0
                for future in as_completed(futures):
                    done += 1
                    try:
                        result = future.result()
                    except Exception as exc:  # never lose a host silently
                        result = CheckResult(
                            host=futures[future], status=ERROR,
                            detail=f"{type(exc).__name__}: {exc}")
                    results.append(result)
                    if on_result:
                        on_result(result, done, total)
        results.sort(key=lambda r: (STATUS_ORDER.get(r.status, 9), r.host))
        return results


def summarise(results: list[CheckResult]) -> dict[str, int]:
    summary = {VULNERABLE: 0, POTENTIAL: 0, NOT_VULNERABLE: 0,
               NO_CNAME: 0, ERROR: 0}
    for result in results:
        summary[result.status] = summary.get(result.status, 0) + 1
    summary["TOTAL"] = len(results)
    return summary
