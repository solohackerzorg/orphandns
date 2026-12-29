# Contributing

Thanks for helping improve OrphanDNS DNS Takeover Watch.

1. Open an issue first for new fingerprint services, with the CNAME suffix,
   unclaimed-page evidence and whether NXDOMAIN alone is exploitable.
2. Keep the tool zero-dependency and English-only.
3. Add offline tests for every behaviour change.
4. Run `python -m unittest discover -s tests -v` before opening a pull request.
5. Never add code that claims, registers or modifies a third-party resource.
