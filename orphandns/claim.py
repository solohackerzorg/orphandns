"""Passive claimability assessment. Never claims a resource."""
from __future__ import annotations

def assess_claimability(status, service, fingerprint, target_nxdomain, claimable=None):
    """Return (label, guidance). Passive evidence only; no registration attempt."""
    if status == "VULNERABLE" and fingerprint:
        label = "likely-claimable" if claimable is not False else "verify-provider-rules"
        return label, (f"The {service or 'provider'} unclaimed-resource fingerprint matched. "
                       "Verify ownership and provider rules manually before any claim; "
                       "OrphanDNS never registers or claims resources for you.")
    if status == "VULNERABLE" and target_nxdomain:
        return "likely-claimable", ("The CNAME target is NXDOMAIN on a service known for "
                                    "NXDOMAIN takeover. Verify manually; do not claim "
                                    "resources on domains you do not own or lack permission for.")
    if status == "POTENTIAL":
        return "unknown", ("Evidence is a lead, not proof of claimability. Check the provider "
                           "account, DNS history and HTTP response manually.")
    if status == "ERROR":
        return "unknown", "DNS or HTTP evidence was incomplete. Retry before drawing a conclusion."
    return "not-indicated", "No unclaimed-resource evidence was found in this check."
