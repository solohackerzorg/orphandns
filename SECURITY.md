# Security Policy

Use OrphanDNS only on domains you own or are explicitly authorised to test.
It performs passive evidence checks and never registers or claims third-party resources.

The HTTP fingerprint fetch does not verify TLS certificates, because
dangling hosts routinely serve expired or mismatched certificates;
fingerprint evidence is a lead to verify manually. Fetches to hosts
that resolve to non-public addresses are blocked by default and only
allowed with the explicit `--allow-private-http` flag.

Report vulnerabilities in OrphanDNS through GitHub Security Advisories for
`solohackerzorg/orphandns`, or open a minimal issue without exploit details if
advisories are unavailable. Never include live credentials or proxy passwords.
