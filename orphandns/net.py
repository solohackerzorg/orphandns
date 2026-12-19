"""HTTP fetching with User-Agent switching and optional proxy rotation.

Proxy rules (by design, so a hunt never dies because of proxies):
* No proxy list given  -> direct connection, hunt runs normally.
* Proxy list given     -> proxies rotate per request.
* A proxy fails        -> it is benched and the next one is tried.
* Every proxy fails    -> fall back to a direct connection, unless the
  user explicitly passes --proxy-strict.
"""
from __future__ import annotations

import itertools
import random
import ssl
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.39 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0",
)


class UserAgentSwitcher:
    """Rotates browser User-Agents, or pins one when the user asks."""

    def __init__(self, fixed: str | None = None, rotate: bool = True,
                 seed: int | None = None):
        self.fixed = fixed
        self.rotate = rotate and not fixed
        self._rng = random.Random(seed)
        self._lock = threading.Lock()
        self._last: str | None = None

    def next(self) -> str:
        if self.fixed:
            return self.fixed
        if not self.rotate:
            return USER_AGENTS[0]
        with self._lock:
            choice = self._rng.choice(USER_AGENTS)
            while choice == self._last and len(USER_AGENTS) > 1:
                choice = self._rng.choice(USER_AGENTS)
            self._last = choice
            return choice


def normalise_proxy(raw: str) -> str | None:
    """Accept host:port, user:pass@host:port or scheme://... forms."""
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    if "://" not in value:
        value = "http://" + value
    scheme = value.split("://", 1)[0].lower()
    if scheme not in {"http", "https"}:
        # SOCKS needs a third-party library; skip it rather than crash.
        return None
    return value


def load_proxies(path: str | Path | None = None,
                 inline: list[str] | None = None) -> list[str]:
    proxies: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = list(inline or [])
    if path:
        text = Path(path).read_text(encoding="utf-8", errors="ignore")
        candidates.extend(text.splitlines())
    for raw in candidates:
        proxy = normalise_proxy(raw)
        if proxy and proxy not in seen:
            seen.add(proxy)
            proxies.append(proxy)
    return proxies


class ProxyPool:
    """Round-robin proxies with benching; empty pool means direct."""

    def __init__(self, proxies: list[str] | None = None):
        self.proxies = list(proxies or [])
        self._cycle = itertools.cycle(self.proxies) if self.proxies else None
        self._benched: set[str] = set()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self.proxies)

    @property
    def healthy(self) -> list[str]:
        return [p for p in self.proxies if p not in self._benched]

    def next(self) -> str | None:
        if not self._cycle:
            return None
        with self._lock:
            for _ in range(len(self.proxies)):
                candidate = next(self._cycle)
                if candidate not in self._benched:
                    return candidate
            return None  # all benched -> caller falls back to direct

    def bench(self, proxy: str | None) -> None:
        if proxy:
            with self._lock:
                self._benched.add(proxy)


@dataclass
class FetchResult:
    url: str
    status: int | None = None
    body: str = ""
    final_url: str | None = None
    error: str | None = None
    proxy_used: str | None = None
    user_agent: str | None = None


class Fetcher:
    def __init__(self, ua_switcher: UserAgentSwitcher | None = None,
                 proxy_pool: ProxyPool | None = None,
                 timeout: float = 8.0, proxy_strict: bool = False,
                 max_bytes: int = 262_144):
        self.ua = ua_switcher or UserAgentSwitcher()
        self.proxies = proxy_pool or ProxyPool()
        self.timeout = timeout
        self.proxy_strict = proxy_strict
        self.max_bytes = max_bytes
        self._ssl = ssl.create_default_context()
        self._ssl.check_hostname = False
        self._ssl.verify_mode = ssl.CERT_NONE

    def _open_once(self, url: str, proxy: str | None,
                   user_agent: str) -> FetchResult:
        request = urllib.request.Request(url, headers={
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        })
        handlers: list = [urllib.request.HTTPSHandler(context=self._ssl)]
        if proxy:
            handlers.append(urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy}))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read(self.max_bytes)
                return FetchResult(
                    url=url, status=response.status,
                    body=raw.decode("utf-8", "replace"),
                    final_url=response.geturl(), proxy_used=proxy,
                    user_agent=user_agent)
        except urllib.error.HTTPError as exc:
            # A 404 body is exactly where takeover fingerprints live.
            try:
                raw = exc.read(self.max_bytes)
            except Exception:
                raw = b""
            return FetchResult(
                url=url, status=exc.code,
                body=raw.decode("utf-8", "replace"),
                final_url=exc.geturl() if hasattr(exc, "geturl") else url,
                proxy_used=proxy, user_agent=user_agent)
        except Exception as exc:  # DNS, TLS, timeout, proxy refusal...
            return FetchResult(url=url, error=f"{type(exc).__name__}: {exc}",
                               proxy_used=proxy, user_agent=user_agent)

    def fetch(self, url: str) -> FetchResult:
        user_agent = self.ua.next()
        attempts: list[str | None] = []
        if len(self.proxies):
            # Try up to three distinct proxies before giving up on them.
            for _ in range(min(3, len(self.proxies))):
                proxy = self.proxies.next()
                if proxy and proxy not in attempts:
                    attempts.append(proxy)
            if not self.proxy_strict:
                attempts.append(None)  # direct fallback: hunt never stops
        else:
            attempts = [None]

        last: FetchResult | None = None
        for proxy in attempts:
            result = self._open_once(url, proxy, user_agent)
            if result.error is None:
                return result
            last = result
            if proxy:
                self.proxies.bench(proxy)
        return last or FetchResult(url=url, error="no fetch attempted",
                                   user_agent=user_agent)
