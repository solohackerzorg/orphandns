<p align="center"><img src="assets/logo.svg" alt="OrphanDNS DNS Takeover Watch" width="720"></p>

# OrphanDNS: DNS Takeover Watch

[![Tests](https://github.com/solohackerzorg/orphandns/actions/workflows/tests.yml/badge.svg)](https://github.com/solohackerzorg/orphandns/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**OrphanDNS DNS Takeover Watch is a free, zero-dependency Python monitor for dangling DNS records. It discovers subdomains automatically, follows CNAME chains, matches 79 takeover-prone service fingerprints, scores confidence, assesses passive claimability, diffs each run against a baseline and produces reports for humans and security pipelines.**

**Live demo:** https://solohackerzorg.github.io/orphandns/

Created by **Muhammad Naseer** ([@solohackerzorg](https://github.com/solohackerzorg)).

## Why it exists

A subdomain takeover starts with an orphaned DNS record: a CNAME still points at GitHub Pages, Heroku, S3, Azure, Shopify or another service after the resource was deleted. An attacker can claim that resource name and serve content from a trusted subdomain. One scan finds today's problem. Monitoring catches the record that becomes dangerous after the next migration, decommission or cleanup.

OrphanDNS never registers or claims a resource. It collects passive evidence, explains how strong that evidence is and leaves verification and reporting to a human.

## What is new in v2.2

- **`--fail-on error` for CI:** fail the job when any verdict is `ERROR` (unknown), not only when a host is `VULNERABLE`.
- **Private-address HTTP is default-deny:** a checked host that resolves to a loopback, LAN or link-local address is not fetched, and redirects to such hosts are blocked. Pass `--allow-private-http` only for internal-only hosts you own.
- **Chain and fingerprint accuracy:** an exactly-8-hop CNAME chain that terminates is accepted (longer chains say so, instead of a false "loop"), S3 matching requires a real `amazonaws.com` domain, and a fingerprint served by a different tenant of the same service after a redirect is downgraded to weak evidence.
- **Stricter validation everywhere:** DoH answers get the same owner/chain checks as UDP, watch runs always diff against the previous state, baseline/discovery terminal escapes are stripped, and `nan`/`inf`/empty resolver inputs are rejected.

## What is new in v2.1

- **Weak-evidence tier:** generic signatures such as a plain "404 Not Found" score `POTENTIAL` (confidence 60), never `VULNERABLE` alone; fingerprints served after a redirect to an unrelated host are downgraded too.
- **S3 regional endpoints** (`bucket.s3.us-east-1.amazonaws.com` and dualstack forms) are recognised.
- **Stricter DNS validation:** answers must match the question asked, CNAME loops report `ERROR`, and NODATA targets report `POTENTIAL`.
- **`--no-doh`** and custom `--dns-server` resolvers never leak queries to public DNS-over-HTTPS.

## What is new in v2

- **Monitoring state and baseline diffs:** save one run, diff the next, and see new hosts, escalations, CNAME changes and removed hosts.
- **Watch mode:** repeat checks on an interval; later runs diff against the previous state automatically.
- **Risky-change alerts:** export changes as JSON and optionally POST them to an HTTPS webhook.
- **Passive claim checks:** every result carries confidence, risk, claimability, evidence, guidance and remediation.
- **79 service fingerprints:** expanded catalog with category, claimability and remediation metadata.
- **Rich reports:** JSON, CSV, TXT, Markdown, standalone HTML and SARIF.
- **CI controls:** `--fail-on vulnerable|potential|error|never` and `--min-confidence`.
- **Catalog tools:** `--list-fingerprints` and `--export-fingerprints`.
- **New identity and demo:** logo, favicon, social preview and a browser fingerprint demo.

## Features

- Automatic subdomain discovery from crt.sh, Cert Spotter, HackerTarget, AlienVault OTX, urlscan.io and RapidDNS.
- Bring your own `.txt` list or a whole directory of lists, optionally recursive.
- Built-in dependency-free DNS client with full multi-hop CNAME chain analysis.
- Dangling NXDOMAIN detection, including unknown services.
- Honest verdicts: `VULNERABLE` only with an unclaimed-resource fingerprint or a known NXDOMAIN-vulnerable service; promising leads stay `POTENTIAL`; DNS failures stay `ERROR`, never safe.
- Optional proxy rotation with dead-proxy benching and direct fallback, plus a rotating User-Agent switcher.
- Colour terminal output with status pills, confidence and claimability, plus `--no-color` and `--quiet` for scripts.
- Zero dependencies. Pure Python 3.10+ standard library on Windows, macOS and Linux.
- Interactive menu when run with no arguments.

## Installation

```bash
git clone https://github.com/solohackerzorg/orphandns.git
cd orphandns
pip install .
```

Or run without installing:

```bash
python -m orphandns example.com
```

### Docker (GitHub Container Registry)

No Python needed. The image is published to GitHub Container Registry:

```bash
docker run --rm ghcr.io/solohackerzorg/orphandns:latest example.com
docker run --rm ghcr.io/solohackerzorg/orphandns:2.2.0 --list-fingerprints
```

To keep baselines and reports between runs, mount the current folder:

```bash
docker run --rm -v "$PWD:/work" -w /work ghcr.io/solohackerzorg/orphandns:latest example.com --state state.json -o report.html
```

## Quick start

### Scan and save a monitoring baseline

```bash
orphandns example.com --claim-check --state state.json -o report.html
```

### Diff the next run and export risky changes

```bash
orphandns example.com --baseline state.json --state state.json --changes-output changes.json
```

### Watch mode with a webhook

```bash
orphandns example.com --state state.json --watch-runs 24 --watch-interval 3600 --webhook https://hooks.example.com/orphandns
```

### Your own lists

```bash
orphandns --list subdomains.txt -o report.sarif
orphandns --dir ./my-lists/ --recursive -o report.md
```

### Fingerprint catalog

```bash
orphandns --list-fingerprints
orphandns --export-fingerprints fingerprints.json
```

## Example output

```text
VULNERABLE     old-blog.example.com [GitHub Pages]
   CNAME: user.github.io
   CNAME points to unclaimed GitHub Pages resource; fingerprint matched
   confidence 95% | risk critical | claimability likely-claimable

Watch diff: 3 change(s), 1 risky
   escalated: old-blog.example.com POTENTIAL -> VULNERABLE
```

## How verdicts work

| Status | Meaning |
|---|---|
| `VULNERABLE` | Unclaimed-resource fingerprint matched, or an NXDOMAIN-vulnerable service target is dangling. |
| `POTENTIAL` | Takeover-prone service or dangling target, without proof the resource is claimable. Verify manually. |
| `NOT_VULNERABLE` | CNAME target resolves normally and no unclaimed fingerprint was seen. |
| `NO_CNAME` | No CNAME record, or the host itself is NXDOMAIN. |
| `ERROR` | DNS evidence was incomplete. This is unknown, never safe. |

Confidence is an evidence score, not a guarantee: fingerprint-confirmed findings score 95, NXDOMAIN-vulnerable findings 85, dangling potential findings 65, generic-fingerprint leads 60 and service-only leads 45.

## Reports and monitoring

Report format follows the file extension, or force it with `--format`:

```bash
orphandns example.com -o report.json
orphandns example.com -o report.csv
orphandns example.com -o report.md
orphandns example.com -o report.html
orphandns example.com -o report.sarif
```

SARIF output works with GitHub code scanning and other security tooling. State files are plain JSON, so cron, GitHub Actions and shell pipelines can archive or compare them without a database.

## Usage

```text
orphandns [domain] [options]

Input:
  domain                  root domain for automatic subdomain discovery
  -d, --domain DOMAIN     root domain
  -l, --list FILE         .txt file with subdomains
  --dir DIRECTORY         directory of .txt lists
  --recursive             include sub-directories
  --sources LIST          crtsh,certspotter,hackertarget,otx,urlscan,rapiddns
  --no-discover           check only the domain itself

Monitoring:
  --state FILE            save monitoring state JSON
  --baseline FILE         diff against a previous state/report JSON
  --changes-output FILE   write baseline changes JSON
  --webhook URL           HTTPS webhook for risky-change alerts
  --watch-runs N          repeat checks in watch mode
  --watch-interval SEC    seconds between watch runs
  --claim-check           show passive claimability guidance
  --min-confidence N      display findings at or above this confidence
  --fail-on MODE          vulnerable, potential, error or never

Network and output:
  --proxies FILE          optional proxy list
  --proxy URL             single proxy, repeatable
  --proxy-strict          never fall back to direct
  -t, --threads N         parallel checks (default: 20)
  --timeout SECONDS       per-request timeout (default: 8)
  --dns-server IP         resolver IP or hostname, repeatable (disables DoH fallback)
  --no-doh                never fall back to public DNS-over-HTTPS
  --no-http               DNS-only check
  --allow-private-http    fetch internal/private-address hosts (off by default)
  -o, --output FILE       json, csv, txt, md, html or sarif report
  --list-fingerprints     print the 79-service catalog
  --export-fingerprints   write the catalog as JSON
  --vulnerable-only       show vulnerable and potential hosts only
  --quiet                 summary only
  --no-color              disable coloured output
  --no-banner             hide the banner
```

Exit code is `1` when the `--fail-on` threshold is met, `2` for usage/input errors and `0` otherwise. `--fail-on error` fails on `VULNERABLE` and on unknown `ERROR` verdicts, which is the strictest mode for CI.

## Responsible use

Use OrphanDNS only on domains you own or are explicitly authorised to test, such as in-scope bug bounty programmes. Verify every finding manually and report it responsibly. Never claim a resource on someone else's subdomain without permission.

By default the HTTP check refuses hosts that are, or resolve to, non-public addresses (loopback, LAN, link-local and cloud-metadata ranges), including after redirects, so a dangling record cannot bounce the tool at internal services. `--allow-private-http` lifts that guard for internal-only hosts you own; a DNS-rebinding race between the check and the connection remains possible, so keep the flag off for untrusted targets. TLS certificate verification is disabled for the fingerprint fetch, because dangling hosts routinely serve expired or mismatched certificates; treat fingerprint evidence as a lead to verify, not proof on its own.

## FAQ

**What is a dangling CNAME?** A DNS record that still points at a third-party resource (a GitHub Pages site, an S3 bucket, a Heroku app) after that resource was deleted. Anyone who can re-register the resource name can serve content from the trusted subdomain.

**Does OrphanDNS claim resources?** No. It collects passive evidence, scores confidence and explains claimability. Registration, verification and reporting stay with a human.

**Why is a finding only `POTENTIAL`?** The CNAME points at a takeover-prone service, but no unclaimed-resource fingerprint was seen, or only a generic one. `VULNERABLE` needs strong fingerprint evidence or an NXDOMAIN target on a known NXDOMAIN-vulnerable service. `ERROR` means the evidence was incomplete and the verdict is unknown, never safe.

**How do I use it in CI?** Save a baseline with `--state`, diff later runs with `--baseline`, upload the SARIF report to code scanning, and gate the job with `--fail-on error` so unknown verdicts fail too.

**Are discovery results complete?** Sources are free public feeds and each can rate-limit or truncate; Cert Spotter pagination is not followed, so very large domains may return a first page only. Combine discovery with your own `--list` for full coverage.

## Development

```bash
python -m unittest discover -s tests -v
```

The suite is fully offline and covers DNS parsing, fingerprints, discovery parsers, checker verdicts, confidence and claimability, watch diffs, report writers, proxy pooling and input cleaning.

## Roadmap

- Optional API keys for higher discovery limits.
- Community fingerprint submissions with evidence requirements.
- Scheduled GitHub Action example for daily monitoring.
- Historical trend charts in the HTML report.

## Related tools

- [LeakLynx](https://github.com/solohackerzorg/leaklynx): secrets scanner for code, staged changes and git history.
- [NetDoctor](https://github.com/solohackerzorg/netdoctor): DNS, email authentication, TLS and domain health checker.
- [JOSE Lab](https://github.com/solohackerzorg/jose-lab): JWT, JWK and JWE security auditor.
- [PR Tracker](https://github.com/solohackerzorg/pr-tracker): open source pull request tracker.

## License

MIT. See [LICENSE](LICENSE).

## Author

**Muhammad Naseer**, founder and technologist, Islamabad, Pakistan.
GitHub: [@solohackerzorg](https://github.com/solohackerzorg)

**Keywords:** subdomain takeover monitoring, dangling DNS, CNAME takeover, DNS security, claimability check, baseline diff, SARIF, certificate transparency, passive DNS, bug bounty recon, Python security tool.
