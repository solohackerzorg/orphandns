"""OrphanDNS command line interface.

Three ways to feed it hosts:
  1. Auto discovery :  orphandns example.com
  2. A .txt list    :  orphandns --list subdomains.txt
  3. A directory    :  orphandns --dir ./my-lists/   (every .txt inside)

Proxies are optional. With a proxy list they rotate and dead ones are
benched; without one (or when all proxies die) the hunt continues on a
direct connection instead of stopping.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __version__
from .banner import Palette, banner, colours_enabled
from .checker import POTENTIAL, VULNERABLE, Checker
from .discovery import ALL_SOURCES, Discoverer
from .dns import DNSResolver
from .inputs import clean_hostname, dedupe, load_directory, load_list_file
from .net import Fetcher, ProxyPool, UserAgentSwitcher, load_proxies
from .report import render_result, render_summary, write_report


def _enable_windows_terminal() -> None:
    """Turn on ANSI colours + UTF-8 on Windows consoles (PowerShell/cmd)."""
    if sys.platform != "win32":
        return
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # STDOUT, STDERR
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="orphandns",
        description="OrphanDNS by Muhammad Naseer - automated subdomain "
                    "takeover checker with auto subdomain discovery, "
                    "CNAME analysis, fingerprint matching, proxy rotation "
                    "and a User-Agent switcher.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  orphandns example.com
  orphandns -d example.com --proxies proxies.txt -o report.json
  orphandns --list subdomains.txt --threads 30
  orphandns --dir ./lists/ --recursive -o report.csv
  orphandns -d example.com --list extra.txt --vulnerable-only
  orphandns                      (interactive menu)

Only test domains you own or are authorised to test.""")
    parser.add_argument("domain", nargs="?",
                        help="root domain for automatic subdomain discovery")
    parser.add_argument("-d", "--domain", dest="domain_opt",
                        help="root domain (same as positional)")
    parser.add_argument("-l", "--list", dest="list_file",
                        help=".txt file with subdomains, one per line")
    parser.add_argument("--dir", dest="directory",
                        help="directory containing .txt subdomain lists")
    parser.add_argument("--recursive", action="store_true",
                        help="read .txt files in sub-directories too")
    parser.add_argument("--sources", default="all",
                        help="discovery sources, comma separated: "
                             + ",".join(ALL_SOURCES) + " (default: all)")
    parser.add_argument("--no-discover", action="store_true",
                        help="with a domain, check only the domain itself")
    parser.add_argument("--proxies",
                        help=".txt file with proxies, one per line "
                             "(optional; hunt runs direct without it)")
    parser.add_argument("--proxy", action="append", default=[],
                        help="single proxy, repeatable: http://host:port")
    parser.add_argument("--proxy-strict", action="store_true",
                        help="never fall back to a direct connection")
    parser.add_argument("--user-agent",
                        help="pin one User-Agent instead of rotating")
    parser.add_argument("--no-ua-rotate", action="store_true",
                        help="disable the User-Agent switcher")
    parser.add_argument("-t", "--threads", type=_bounded_int(1, 200), default=20,
                        help="parallel checks (default: 20)")
    parser.add_argument("--timeout", type=_positive_float, default=8.0,
                        help="per-request timeout seconds (default: 8)")
    parser.add_argument("--delay", type=_non_negative_float, default=0.0,
                        help="delay between checks in single-thread mode")
    parser.add_argument("--dns-server", action="append", default=[],
                        help="DNS resolver to query, repeatable "
                             "(default: 1.1.1.1, 8.8.8.8, 9.9.9.9)")
    parser.add_argument("--no-http", action="store_true",
                        help="DNS-only check, skip HTTP fingerprinting")
    parser.add_argument("-o", "--output",
                        help="report file: .json, .csv or .txt")
    parser.add_argument("--format", choices=["json", "csv", "txt"],
                        help="force report format")
    parser.add_argument("--vulnerable-only", action="store_true",
                        help="only show vulnerable and potential hosts")
    parser.add_argument("--quiet", action="store_true",
                        help="only print the summary")
    parser.add_argument("--no-color", action="store_true",
                        help="disable coloured output")
    parser.add_argument("--no-banner", action="store_true",
                        help="hide the banner")
    parser.add_argument("--version", action="version",
                        version=f"OrphanDNS {__version__} by {__author__}")
    return parser


def _interactive(palette: Palette) -> argparse.Namespace | None:
    print(palette.heading("  Choose a mode:"))
    print("    [1] Auto discovery   - give a domain, subdomains are found for you")
    print("    [2] .txt list file   - check subdomains from one file")
    print("    [3] Directory        - check every .txt list in a folder")
    print("    [0] Exit")
    try:
        choice = input("\n  > ").strip()
        args = build_parser().parse_args([])
        if choice == "1":
            args.domain = input("  Root domain (e.g. example.com): ").strip()
        elif choice == "2":
            args.list_file = input("  Path to .txt list: ").strip()
        elif choice == "3":
            args.directory = input("  Path to directory: ").strip()
            args.recursive = input(
                "  Include sub-directories? [y/N]: ").strip().lower() == "y"
        else:
            return None
        proxy_path = input(
            "  Proxy list .txt (optional, press Enter to skip): ").strip()
        args.proxies = proxy_path or None
        output = input(
            "  Report file (optional, e.g. report.json): ").strip()
        args.output = output or None
        return args
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _bounded_int(low: int, high: int):
    def parse(value: str) -> int:
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                f"must be between {low} and {high}")
        return number
    return parse


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _non_negative_float(value: str) -> float:
    number = float(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be 0 or greater")
    return number


def run(args: argparse.Namespace) -> int:
    palette = Palette(colours_enabled(args.no_color))
    if not args.no_banner:
        print(banner(palette))

    if args.domain and args.domain_opt and \
            clean_hostname(args.domain) != clean_hostname(args.domain_opt):
        print(palette.red("  Give the domain once, not two different domains."))
        return 2
    root = clean_hostname(args.domain_opt or args.domain or "")
    if (args.domain or args.domain_opt) and not root:
        print(palette.red("  Invalid domain given."))
        return 2

    # --- proxies: optional, never a blocker ---------------------------
    try:
        proxies = load_proxies(args.proxies, args.proxy)
    except OSError as exc:
        print(palette.yellow(
            f"  ⚠ Could not read proxy list ({exc}); continuing direct."))
        proxies = load_proxies(None, args.proxy)
    pool = ProxyPool(proxies)
    if proxies:
        print(f"  🌐 {palette.bold('Proxies loaded:')} "
              f"{palette.cyan(str(len(proxies)))} "
              f"{palette.dim('(rotation on, direct fallback ' + ('off' if args.proxy_strict else 'on') + ')')}")
    else:
        print(f"  🌐 {palette.bold('Proxies:')} "
              f"{palette.dim('none given, running on a direct connection')}")

    ua = UserAgentSwitcher(fixed=args.user_agent,
                           rotate=not args.no_ua_rotate)
    ua_mode = ("pinned" if args.user_agent else
               "off" if args.no_ua_rotate else "rotating")
    print(f"  🕵️  {palette.bold('User-Agent switcher:')} "
          f"{palette.magenta(ua_mode)}")
    fetcher = Fetcher(ua_switcher=ua, proxy_pool=pool,
                      timeout=args.timeout, proxy_strict=args.proxy_strict)

    # --- gather hosts ---------------------------------------------------
    hosts: list[str] = []
    if root and not args.no_discover:
        sources = (list(ALL_SOURCES) if args.sources == "all"
                   else [s.strip() for s in args.sources.split(",") if s.strip()])
        unknown = [s for s in sources if s not in ALL_SOURCES]
        if unknown:
            print(palette.yellow(f"  ⚠ Unknown sources ignored: {', '.join(unknown)}"))
        sources = [s for s in sources if s in ALL_SOURCES]
        if not sources:
            print(palette.red(
                "  No valid discovery sources. Choose from: "
                + ", ".join(ALL_SOURCES) + " (or use --no-discover)."))
            return 2
        print(f"\n  🔎 {palette.heading('Discovering subdomains')} "
              f"{palette.dim('of')} {palette.bold(root)} "
              f"{palette.dim('from ' + str(len(sources)) + ' sources...')}")
        discoverer = Discoverer(fetcher)

        def on_source(result):
            if result.error:
                print(palette.yellow(
                    f"     {result.source:<12} unavailable ({result.error}); "
                    "continuing with other sources"))
            else:
                print(f"     {palette.accent('›')} {result.source:<12} "
                      f"{palette.green(str(len(result.hosts)))} "
                      f"{palette.dim('hosts')}")

        found, _results = discoverer.discover(root, sources, on_source)
        hosts.extend(found)
        print(f"  📋 {palette.bold(str(len(dedupe(hosts))))} "
              f"{palette.dim('unique hosts after discovery (duplicates removed)')}")
    elif root:
        hosts.append(root)

    if args.list_file:
        try:
            listed = load_list_file(args.list_file)
        except OSError as exc:
            print(palette.red(f"  Could not read list file: {exc}"))
            return 2
        print(f"  📄 {len(listed)} hosts from {args.list_file}")
        hosts.extend(listed)

    if args.directory:
        try:
            listed, files = load_directory(args.directory, args.recursive)
        except OSError as exc:
            print(palette.red(f"  Could not read directory: {exc}"))
            return 2
        print(f"  📁 {len(listed)} hosts from {len(files)} .txt file(s) "
              f"in {args.directory}")
        hosts.extend(listed)

    hosts = dedupe(hosts)
    if not hosts:
        print(palette.red("  No hosts to check. Give a domain, --list or --dir."))
        return 2

    # --- check ------------------------------------------------------------
    servers = tuple(args.dns_server) or ("1.1.1.1", "8.8.8.8", "9.9.9.9")
    checker = Checker(
        resolver=DNSResolver(servers=servers,
                             timeout=min(args.timeout, 6.0)),
        fetcher=fetcher, check_http=not args.no_http)
    print(f"\n  👻 {palette.heading('Checking')} "
          f"{palette.bold(str(len(hosts)))} {palette.dim('host(s) with')} "
          f"{palette.cyan(str(args.threads))} {palette.dim('threads...')}\n")

    def on_result(result, done, total):
        if args.quiet:
            return
        if args.vulnerable_only and result.status not in (VULNERABLE, POTENTIAL):
            return
        print(render_result(result, palette))
        print(palette.dim(f"     [{done}/{total}]"))

    results = checker.check_many(hosts, threads=max(1, args.threads),
                                 delay=args.delay, on_result=on_result)
    print(render_summary(results, palette))

    if args.output:
        try:
            saved = write_report(results, args.output, args.format,
                                 target=root)
            print(f"  💾 {palette.bold('Report saved:')} {palette.cyan(str(saved))}")
        except (OSError, ValueError) as exc:
            print(palette.red(f"  Could not save report: {exc}"))
            return 1

    return 1 if any(r.status == VULNERABLE for r in results) else 0


def main(argv: list[str] | None = None) -> int:
    _enable_windows_terminal()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.domain or args.domain_opt or args.list_file or args.directory):
        if sys.stdin.isatty():
            palette = Palette(colours_enabled(args.no_color))
            if not args.no_banner:
                print(banner(palette))
            interactive = _interactive(palette)
            if interactive is None:
                return 0
            interactive.no_banner = True
            return run(interactive)
        parser.print_help()
        return 2
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\n  Interrupted. Partial hunt stopped by user.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
