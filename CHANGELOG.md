# Changelog

## 2.2.0 - 2027-01-02

- New `--fail-on error` CI mode: exit 1 when any verdict is `ERROR`
  (unknown) as well as when a host is `VULNERABLE`, so a pipeline never
  treats an incomplete check as safe.
- HTTP fetching is default-deny for non-public addresses: a checked host
  that is, or resolves to, a loopback, LAN or link-local address is not
  fetched, and redirects to such hosts are blocked. Use the new
  `--allow-private-http` flag only for internal-only hosts you own.
- A CNAME chain of exactly 8 hops that terminates is now accepted;
  longer chains report "longer than 8 hops" instead of a false loop.
- S3 label-prefix matching requires a real `amazonaws.com` domain, and a
  fingerprint served after a redirect to a different tenant of the same
  service (for example another `*.github.io` site) is downgraded to
  weak evidence.
- DNS-over-HTTPS answers get the same owner and CNAME-chain validation
  as UDP answers. UDP replies must also come from source port 53, and
  address lookups follow a CNAME returned in an A/AAAA answer.
- Watch mode runs after the first always diff against the previous
  run's `--state`, even when a separate `--baseline` was given.
- Terminal-escape injection through baseline JSON and discovery errors
  is stripped; Markdown heading/backtick injection is escaped; SARIF
  locations are real URIs; CSV reports include `weak_fingerprint`,
  `evidence` and `claim_guidance`.
- `--timeout`, `--delay` and `--watch-interval` reject `nan`/`inf`, and
  an empty `--dns-server` is rejected instead of silently falling back.
- Underscore labels such as `_dmarc.example.com` are accepted, Unicode
  root domains match punycode hosts, discovery parsers tolerate
  malformed entries, the Ngrok wildcard signature is bounded, and
  `--delay` now rate-limits check starts in threaded mode too.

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
