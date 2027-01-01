"""Automatic subdomain discovery from free public sources.

Every source is optional and failure-tolerant: if one source is rate
limited or down, the others still run and the partial result is used.
Duplicates across sources are removed, so re-running a source never
re-checks the same host twice.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable

from .inputs import belongs_to, clean_hostname
from .net import Fetcher


@dataclass
class SourceResult:
    source: str
    hosts: list[str] = field(default_factory=list)
    error: str | None = None


def _extract(names, root: str) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for name in names:
        for chunk in str(name).replace("\\n", "\n").splitlines():
            host = clean_hostname(chunk)
            if host and belongs_to(host, root) and host not in seen:
                seen.add(host)
                hosts.append(host)
    return hosts


def parse_crtsh(body: str, root: str) -> list[str]:
    data = json.loads(body)
    names = []
    for entry in data if isinstance(data, list) else []:
        if isinstance(entry, dict):
            names.append(entry.get("name_value", ""))
            names.append(entry.get("common_name", ""))
    return _extract(names, root)


def parse_certspotter(body: str, root: str) -> list[str]:
    data = json.loads(body)
    names = []
    for entry in data if isinstance(data, list) else []:
        if isinstance(entry, dict):
            dns_names = entry.get("dns_names")
            if isinstance(dns_names, str):
                names.append(dns_names)  # never iterate its characters
            elif isinstance(dns_names, (list, tuple)):
                names.extend(dns_names)
    return _extract(names, root)


def parse_hackertarget(body: str, root: str) -> list[str]:
    if "error" in body.lower() and "," not in body:
        # Remote body text is printed to the terminal; strip escapes.
        raise ValueError("".join(
            ch if ch.isprintable() else "?"
            for ch in body.strip()[:160]))
    names = [line.split(",", 1)[0] for line in body.splitlines() if line.strip()]
    return _extract(names, root)


def parse_otx(body: str, root: str) -> list[str]:
    data = json.loads(body)
    names = []
    for entry in (data.get("passive_dns") or []) if isinstance(data, dict) else []:
        if isinstance(entry, dict):
            names.append(entry.get("hostname", ""))
    return _extract(names, root)


def parse_urlscan(body: str, root: str) -> list[str]:
    data = json.loads(body)
    names = []
    for entry in (data.get("results") or []) if isinstance(data, dict) else []:
        page = entry.get("page") if isinstance(entry, dict) else None
        if isinstance(page, dict):
            names.append(page.get("domain", ""))
    return _extract(names, root)


def parse_rapiddns(body: str, root: str) -> list[str]:
    import re
    # Tokenise first: a substring regex would carve a.example.com out of
    # a.example.com.evil.com and invent a host that was never listed.
    names = re.findall(r"[a-z0-9_.-]+", body.lower())
    return _extract(names, root)


SOURCES: dict[str, tuple[str, Callable[[str, str], list[str]]]] = {
    "crtsh": ("https://crt.sh/?q=%25.{domain}&output=json", parse_crtsh),
    "certspotter": (
        "https://api.certspotter.com/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names", parse_certspotter),
    "hackertarget": (
        "https://api.hackertarget.com/hostsearch/?q={domain}",
        parse_hackertarget),
    "otx": ("https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            parse_otx),
    "urlscan": ("https://urlscan.io/api/v1/search/?q=domain%3A{domain}&size=100",
                parse_urlscan),
    "rapiddns": ("https://rapiddns.io/subdomain/{domain}?full=1", parse_rapiddns),
}

ALL_SOURCES = tuple(SOURCES.keys())


class Discoverer:
    def __init__(self, fetcher: Fetcher, retries: int = 2,
                 backoff: float = 1.5, delay: float = 0.0):
        self.fetcher = fetcher
        self.retries = max(0, retries)
        self.backoff = backoff
        self.delay = delay

    def run_source(self, name: str, root: str) -> SourceResult:
        template, parser = SOURCES[name]
        url = template.format(domain=urllib.parse.quote(root))
        last_error = None
        for attempt in range(self.retries + 1):
            # crt.sh / certspotter answers for large domains easily exceed
            # the fingerprint body limit; truncating them would lose
            # the whole source to a JSON parse error.
            result = self.fetcher.fetch(url, max_bytes=16_777_216)
            if result.error is None and result.status and result.status < 400:
                try:
                    return SourceResult(name, parser(result.body, root))
                except Exception as exc:
                    last_error = f"parse error: {exc}"
                    break
            last_error = result.error or f"HTTP {result.status}"
            # 429 / 5xx are worth one polite retry; other errors are not.
            if result.status not in (429, 500, 502, 503, 504) and result.error is None:
                break
            if attempt < self.retries:
                time.sleep(self.backoff * (attempt + 1))
        return SourceResult(name, [], last_error)

    def discover(self, root: str, sources: list[str] | None = None,
                 on_source: Callable[[SourceResult], None] | None = None,
                 ) -> tuple[list[str], list[SourceResult]]:
        root = root.strip().lower().rstrip(".")
        chosen = [s for s in (sources or list(ALL_SOURCES)) if s in SOURCES]
        merged: list[str] = [root]
        seen = {root}
        results: list[SourceResult] = []
        for name in chosen:
            result = self.run_source(name, root)
            results.append(result)
            for host in result.hosts:
                if host not in seen:
                    seen.add(host)
                    merged.append(host)
            if on_source:
                on_source(result)
            if self.delay:
                time.sleep(self.delay)
        return merged, results
