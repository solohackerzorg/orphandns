"""Monitoring state, baseline diffs and alert payloads."""
from __future__ import annotations
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from . import __version__
from .checker import summarise

SEVERITY = {"VULNERABLE": 4, "POTENTIAL": 3, "ERROR": 2, "NOT_VULNERABLE": 1, "NO_CNAME": 0}

def snapshot(results, target=None):
    return {"tool": "OrphanDNS", "edition": "DNS Takeover Watch", "version": __version__,
            "target": target, "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summarise(results),
            "results": {r.host: r.to_dict() for r in results}}

def save_state(results, path, target=None):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    # Atomic replace: a crash mid-write must not corrupt the baseline the
    # next monitoring run diffs against.
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(snapshot(results, target), indent=2))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path

def _clean(value):
    # Baseline files are untrusted input: strip terminal escapes and
    # other non-printable characters before anything is printed.
    if isinstance(value, str):
        return "".join(ch if ch.isprintable() else "?" for ch in value)
    if isinstance(value, list):
        return [_clean(item) for item in value]
    return value


def _clean_entry(entry):
    return {key: _clean(value) for key, value in entry.items()}


def load_state(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("baseline state must be a JSON object")
    results = data.get("results", {})
    if isinstance(results, list):
        normalised = {}
        for entry in results:
            if not isinstance(entry, dict) or not isinstance(entry.get("host"), str):
                raise ValueError("baseline results entries must be objects with a host")
            normalised[_clean(entry["host"])] = _clean_entry(entry)
        data["results"] = normalised
    elif isinstance(results, dict):
        if not all(isinstance(v, dict) for v in results.values()):
            raise ValueError("baseline results values must be objects")
        data["results"] = {_clean(host): _clean_entry(entry)
                           for host, entry in results.items()}
    else:
        raise ValueError("baseline results must be an object or a list")
    return data

def diff_results(results, baseline):
    old = baseline.get("results", {}) if baseline else {}
    changes = []
    current = {r.host: r for r in results}
    for host, result in sorted(current.items()):
        before = old.get(host)
        if before is None:
            kind = "new-host"
        elif before.get("status") != result.status:
            kind = "escalated" if SEVERITY.get(result.status,0) > SEVERITY.get(before.get("status"),0) else "changed"
        elif before.get("cname_chain") != result.cname_chain:
            kind = "cname-changed"
        else:
            continue
        changes.append({"host": host, "kind": kind,
                        "from_status": before.get("status") if before else None,
                        "to_status": result.status, "service": result.service,
                        "cname_chain": result.cname_chain, "confidence": result.confidence,
                        "detail": result.detail})
    for host, before in sorted(old.items()):
        if host not in current:
            changes.append({"host": host, "kind": "removed-host",
                            "from_status": before.get("status"), "to_status": None,
                            "service": before.get("service"), "cname_chain": before.get("cname_chain", []),
                            "confidence": before.get("confidence", 0), "detail": "Host was not present in the latest run."})
    return changes

def alert_payload(changes, target=None):
    risky = [c for c in changes if c["to_status"] in ("VULNERABLE", "POTENTIAL")]
    return {"tool": "OrphanDNS", "edition": "DNS Takeover Watch", "target": target,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "risky_changes": len(risky), "changes": changes,
            "text": f"OrphanDNS DNS Takeover Watch: {len(risky)} risky change(s) for {target or 'monitored hosts'}."}
