# Changelog

## 2.1.0 - 2026-12-31

- Generic page signatures (for example a plain "404 Not Found") are now weak
  evidence: `POTENTIAL` at confidence 60, never `VULNERABLE` on their own.
  A fingerprint served after a redirect to an unrelated host is downgraded
  the same way.
- AWS S3 regional endpoints (`bucket.s3.us-east-1.amazonaws.com`,
  dualstack and dash forms) are recognised.
- DNS answers are validated against the question asked, and only records
  owned by the queried name or its CNAME chain count. CNAME loops and
  over-long chains report `ERROR` (unknown), and a target with no A/AAAA
  address (NODATA) reports `POTENTIAL` instead of "resolves normally".
- `--dns-server` accepts hostnames and disables the public DoH fallback so
  custom-resolver queries never leak; `--no-doh` does the same explicitly.
- HTTP redirects from public URLs to loopback, LAN or link-local addresses
  are blocked. Final-URL credentials are redacted from reports, Markdown
  and CSV report injection is neutralised, baseline state saves are atomic
  and malformed baselines fail cleanly.

## 2.0.0 - DNS Takeover Watch

- Monitoring state, baseline diffs, risky-change export, HTTPS webhook alerts and watch mode.
- Passive claimability assessment with confidence, risk, evidence and remediation on every result.
- Fingerprint catalog expanded to 79 services with category, claimability and remediation metadata.
- Markdown, standalone HTML and SARIF reports alongside JSON, CSV and TXT.
- `--claim-check`, `--min-confidence`, `--fail-on`, `--list-fingerprints` and `--export-fingerprints`.
- New logo, favicon, social preview and live browser demo.

## 1.0.1

- DNS validation hardening and proxy-password redaction.

## 1.0.0

- Initial public release.
