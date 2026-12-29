# OrphanDNS: Open Source Subdomain Takeover Checker with Auto Subdomain Discovery

[![OrphanDNS tests status](https://github.com/solohackerzorg/orphandns/actions/workflows/tests.yml/badge.svg)](https://github.com/solohackerzorg/orphandns/actions/workflows/tests.yml)
[![OrphanDNS MIT license](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OrphanDNS requires Python 3.10 or newer](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**OrphanDNS is a free, zero-dependency Python subdomain takeover checker that finds subdomains automatically from a single root domain, follows every CNAME chain, detects dangling DNS records, and matches unclaimed-service fingerprints for 60+ cloud services, with optional proxy rotation and an automatic User-Agent switcher.**

It is built for bug bounty hunters and security engineers who need to find orphaned DNS records before an attacker claims the subdomain.

Give it one domain and it does the rest. Already have your own subdomain lists? Point it at a `.txt` file, or at a whole directory of `.txt` lists, and it checks those instead. No proxies? No problem, the hunt runs direct. Proxies dead mid-hunt? It falls back to a direct connection instead of stopping.

> 👻 Every orphaned subdomain tells a story. Find it before attackers do.
>
> Created by **Muhammad Naseer** ([@solohackerzorg](https://github.com/solohackerzorg))

## What is a subdomain takeover?

A subdomain takeover happens when a subdomain's DNS record, usually a CNAME, still points at a third-party service (GitHub Pages, Heroku, AWS S3, Azure, Shopify and many more) after the resource on that service has been deleted or unclaimed. The DNS record is left "orphaned", and an attacker can register the same resource name on that service and serve content from the victim's trusted subdomain. That leads to phishing, cookie theft, bypassed CSP allowlists and serious brand damage. OrphanDNS finds these dangling records before someone else does.

## Features

- **Automatic subdomain discovery**: one root domain in, subdomains out. Six free sources are queried (crt.sh certificate transparency, Cert Spotter, HackerTarget, AlienVault OTX passive DNS, urlscan.io and RapidDNS), results are merged and duplicates removed.
- **Bring your own lists**: check a single `.txt` file, or a whole directory of `.txt` files (optionally recursive). URLs, wildcards, ports, comments and duplicates in your lists are cleaned up automatically.
- **Full CNAME chain analysis**: follows multi-hop CNAME chains with a built-in, dependency-free DNS client. No dnspython, no external tools.
- **Dangling DNS detection**: CNAME targets that return NXDOMAIN are flagged even when the service is unknown.
- **60+ service fingerprints**: GitHub Pages, GitLab Pages, Heroku, AWS S3, Azure (Websites, CloudApp, Traffic Manager, Blob, CDN), Shopify, Fastly, Pantheon, Tumblr, WordPress.com, Ghost, Surge, Netlify, Vercel, Zendesk, Freshdesk, Help Scout, Read the Docs and many more.
- **Honest verdicts**: `VULNERABLE` only when the service's own unclaimed-page fingerprint matches (or a known NXDOMAIN-vulnerable target is dangling). Everything else promising is `POTENTIAL`, so you verify manually instead of reporting false positives. A failed DNS lookup (SERVFAIL, timeout, truncated answer) is reported as `ERROR`, never as safe.
- **Proxy rotation (optional)**: give a proxy list and requests rotate through it; dead proxies are benched automatically. Give no list, or lose every proxy, and the hunt continues direct. Use `--proxy-strict` if you never want a direct fallback.
- **Automatic User-Agent switcher**: realistic browser User-Agents rotate per request. Pin your own with `--user-agent`, or turn rotation off.
- **Rate-limit resilient discovery**: if one source is limited or down, the others still run and the partial result is used. Re-running never re-checks duplicate hosts.
- **Beautiful terminal output**: true-colour gradient banner, status pills, colour-coded verdicts, live progress and a boxed summary (ANSI colours auto-enabled on Windows PowerShell/cmd), with `--no-color` and `--quiet` for scripts and CI.
- **JSON, CSV and TXT reports**: machine-readable output for pipelines and bug bounty evidence.
- **Zero dependencies**: pure Python 3.10+ standard library. Runs on Windows, macOS and Linux.
- **Interactive menu**: run it with no arguments and pick a mode.

## Installation

```bash
git clone https://github.com/solohackerzorg/orphandns.git
cd orphandns
pip install .
```

Or run it without installing:

```bash
python -m orphandns example.com
```

## Quick start

### 1. Automatic mode: only the main domain

```bash
orphandns example.com
```

OrphanDNS discovers the subdomains itself, removes duplicates, then checks every CNAME record.

### 2. Your own subdomain list (.txt file)

```bash
orphandns --list subdomains.txt
```

### 3. A directory full of .txt lists

```bash
orphandns --dir ./my-lists/
orphandns --dir ./my-lists/ --recursive
```

### 4. Combine everything, with proxies and a report

```bash
orphandns example.com --list extra.txt --proxies proxies.txt -o report.json
```

### 5. Interactive menu

```bash
orphandns
```

## Example output

```text
    ____             __                ____  _   _____
   / __ \____ ___  / /  ___ ____     / __ \/ | / / ___/
  / /_/ / __/ _ \/ _ \/ _ `/ _ \   / / / /  |/ /\__ \
  \____/_/ / .__/_//_/\_,_/_//_/  / /_/ / /|  /___/ /
          /_/                    /_____/_/ |_//____/

        👻  Every orphaned subdomain tells a story. Find it before attackers do.

        OrphanDNS v1.0.1  |  Subdomain Takeover Checker
        Created by Muhammad Naseer  |  github.com/solohackerzorg

  🌐 No proxies given; running on a direct connection.
  🕵️  User-Agent switcher: rotating

  🔎 Discovering subdomains of example.com from 6 sources...
     crtsh        142 hosts
     certspotter  97 hosts
     hackertarget 38 hosts
     otx          64 hosts
     urlscan      21 hosts
     rapiddns     55 hosts
  📋 183 unique hosts after discovery (duplicates removed)

  👻 Checking 183 host(s) with 20 threads...

🔥 VULNERABLE     old-blog.example.com [GitHub Pages]
     CNAME: user.github.io
     CNAME points to unclaimed GitHub Pages resource; fingerprint matched
⚠️  POTENTIAL      shop.example.com [Shopify]
     CNAME: shop.myshopify.com
     CNAME points to Shopify but no unclaimed fingerprint seen; verify manually
```

## How it works

1. **Discovery** (auto mode): the root domain is queried against certificate transparency logs and passive DNS sources. Each source can fail or rate-limit independently; the rest still contribute, and the merged list is deduplicated.
2. **DNS analysis**: for every host, OrphanDNS sends its own DNS queries (default resolvers 1.1.1.1, 8.8.8.8, 9.9.9.9) and follows the full CNAME chain hop by hop.
3. **Service identification**: the final CNAME target is matched against 60+ known takeover-prone services.
4. **Dangling check**: the target itself is resolved; an NXDOMAIN answer means the record points at nothing.
5. **Fingerprint check**: the host is fetched over HTTPS (then HTTP) with a rotating User-Agent and optional proxy rotation, and the response body is matched against the service's unclaimed-page fingerprint.
6. **Verdict**: `VULNERABLE`, `POTENTIAL`, `NOT_VULNERABLE`, `NO_CNAME` or `ERROR`, with the full chain and evidence in the report.

## Usage

```text
orphandns [domain] [options]

Input (combine freely):
  domain                  root domain for automatic subdomain discovery
  -d, --domain DOMAIN     root domain (same as positional)
  -l, --list FILE         .txt file with subdomains, one per line
  --dir DIRECTORY         directory containing .txt subdomain lists
  --recursive             read .txt files in sub-directories too
  --sources LIST          crtsh,certspotter,hackertarget,otx,urlscan,rapiddns
  --no-discover           check only the domain itself, skip discovery

Network:
  --proxies FILE          .txt proxy list (optional; direct without it)
  --proxy URL             single proxy, repeatable
  --proxy-strict          never fall back to a direct connection
  --user-agent UA         pin one User-Agent instead of rotating
  --no-ua-rotate          disable the User-Agent switcher
  -t, --threads N         parallel checks (default: 20)
  --timeout SECONDS       per-request timeout (default: 8)
  --dns-server IP         resolver to query, repeatable
  --no-http               DNS-only check, skip HTTP fingerprinting

Output:
  -o, --output FILE       report file: .json, .csv or .txt
  --format FORMAT         force report format
  --vulnerable-only       only show vulnerable and potential hosts
  --quiet                 only print the summary
  --no-color              disable coloured output
  --no-banner             hide the banner
```

Exit code is `1` when at least one vulnerable host is found, so OrphanDNS drops straight into CI and cron monitoring.

## Proxy format

One proxy per line in a `.txt` file. All of these forms work:

```text
1.2.3.4:8080
http://5.6.7.8:3128
http://user:pass@9.10.11.12:8080
```

Proxy passwords are redacted in every report. Proxies are always optional. Without a list the hunt runs direct; with a list, proxies rotate, dead ones are benched, and if all of them die the hunt falls back to direct rather than stopping (unless `--proxy-strict` is set).

## Who is this for?

- **Bug bounty hunters** who want fast dangling-CNAME recon on a target domain.
- **Security engineers** auditing their own DNS for orphaned records after migrations and decommissions.
- **Red and blue teams** validating subdomain takeover exposure across many domains.
- **Students and researchers** learning how DNS, CNAME chains and cloud service fingerprints fit together.

## FAQ

### How do I find subdomains of a domain automatically?

Run `orphandns example.com`. Subdomains are collected from certificate transparency logs (crt.sh, Cert Spotter), passive DNS (AlienVault OTX, HackerTarget, RapidDNS) and urlscan.io, then deduplicated before checking.

### What if a discovery source rate-limits me?

Nothing breaks. That source is reported as unavailable, the remaining sources still run, and the partial merged result is checked. You can also add your own `.txt` lists to fill any gaps.

### I already have subdomain lists. Can I use them?

Yes. `--list subdomains.txt` checks one file, and `--dir ./lists/` checks every `.txt` file in a directory. Both can be combined with auto discovery in the same run.

### Do I need proxies?

No. Proxies are optional. Without them OrphanDNS connects directly; with them, requests rotate and dead proxies are skipped automatically.

### What does POTENTIAL mean? Is it a false positive?

`POTENTIAL` means the CNAME points at a takeover-prone service, or the target is dangling, but the unclaimed-page fingerprint was not seen. It is a lead to verify manually, not a confirmed finding. `VULNERABLE` is reserved for fingerprint-confirmed or known NXDOMAIN-vulnerable cases.

### Is OrphanDNS legal to use?

Only on domains you own or are explicitly authorised to test, such as in-scope bug bounty programmes. Always verify a finding manually and report it responsibly. Never claim a resource on someone else's subdomain without permission.

## Development

```bash
git clone https://github.com/solohackerzorg/orphandns.git
cd orphandns
python -m unittest discover -s tests -v
```

The test suite is fully offline: DNS packet parsing, fingerprint matching, list and directory loading, proxy pooling, User-Agent rotation, discovery parsers, checker verdicts and report writers are all covered without touching the network.

## Roadmap

- More discovery sources and optional API keys for higher limits
- Additional service fingerprints from community research
- Watch mode: scheduled re-checks with diff alerts for new dangling records
- SARIF output for security tooling pipelines

## Related open source tools

More free, open source security and developer tools by the same author:

- [LeakLynx secrets scanner](https://github.com/solohackerzorg/leaklynx): find leaked API keys, tokens and passwords in code, staged changes and git history before they reach GitHub.
- [NetDoctor domain health checker](https://github.com/solohackerzorg/netdoctor): check DNS, email authentication, TLS and domain health in one place. [Live demo](https://solohackerzorg.github.io/netdoctor/).
- [PR Tracker GitHub pull request tracker](https://github.com/solohackerzorg/pr-tracker): track your open source pull requests across repositories. [Live demo](https://solohackerzorg.github.io/pr-tracker/).
- [Muhammad Naseer on GitHub](https://github.com/solohackerzorg): author profile with more security tools and open source contributions.

## License

MIT. See [LICENSE](LICENSE).

## Author

**Muhammad Naseer**, founder and technologist, Islamabad, Pakistan.
GitHub: [@solohackerzorg](https://github.com/solohackerzorg)

---

**Keywords:** subdomain takeover checker, dangling DNS, CNAME takeover, subdomain enumeration, subdomain discovery, certificate transparency, passive DNS, bug bounty recon, DNS security audit, orphaned subdomain, cloud service fingerprints, GitHub Pages takeover, Heroku takeover, S3 bucket takeover, Azure subdomain takeover, proxy rotation, user-agent switcher, Python security tool, OSINT recon CLI.
