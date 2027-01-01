"""Terminal rendering and JSON / CSV / TXT report writers."""
from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .banner import Palette
from .checker import (ERROR, NO_CNAME, NOT_VULNERABLE, POTENTIAL,
                      VULNERABLE, CheckResult, summarise)

ICONS = {
    VULNERABLE: "🔥",
    POTENTIAL: "⚠️ ",
    NOT_VULNERABLE: "✅",
    NO_CNAME: "➖",
    ERROR: "❌",
}


STATUS_STYLE = {
    VULNERABLE: ((255, 70, 85), "🔥"),
    POTENTIAL: ((255, 200, 40), "⚠️"),
    NOT_VULNERABLE: ((0, 230, 140), "✅"),
    NO_CNAME: ((120, 130, 150), "➖"),
    ERROR: ((255, 120, 60), "❌"),
}


def render_result(result: CheckResult, palette: Palette) -> str:
    bg, icon = STATUS_STYLE.get(result.status, ((150, 150, 150), "•"))
    pill = palette.pill(result.status.ljust(14), bg)
    chain = " -> ".join(result.cname_chain) if result.cname_chain else "-"
    service = palette.accent(f"[{result.service}]") if result.service else ""
    bar = palette.rgb("│", *bg)
    meta = f"confidence {result.confidence}% | risk {result.risk} | claimability {result.claimability}"
    return (f"{icon} {pill} {palette.bold(result.host)} {service}\n"
            f"   {bar} {palette.dim('CNAME:')} {palette.cyan(chain)}\n"
            f"   {bar} {palette.dim(result.detail)}\n"
            f"   {bar} {palette.dim(meta)}")


def render_summary(results: list[CheckResult], palette: Palette) -> str:
    summary = summarise(results)
    width = 64
    top = palette.gradient("╭" + "─" * (width - 2) + "╮")
    bottom = palette.gradient("╰" + "─" * (width - 2) + "╯")
    side = palette.accent("│")

    def row(text: str, plain_len: int) -> str:
        return f"  {side} {text}{' ' * max(width - plain_len - 4, 0)}{side}"

    rows = [
        "",
        "  " + top,
        row(palette.gradient("OrphanDNS DNS Takeover Watch summary"), 36),
        row(palette.dim("─" * (width - 6)), width - 6),
        row(f"🔥 Vulnerable      : {palette.red(str(summary[VULNERABLE]))}", 24),
        row(f"⚠️  Potential       : {palette.yellow(str(summary[POTENTIAL]))}", 24),
        row(f"✅ Not vulnerable  : {palette.green(str(summary[NOT_VULNERABLE]))}", 24),
        row(f"➖ No CNAME        : {summary[NO_CNAME]}", 24),
        row(f"❌ Errors          : {summary[ERROR]}", 24),
        row(f"📋 Total checked   : {palette.bold(str(summary['TOTAL']))}", 24),
        "  " + bottom,
        "",
    ]
    vulnerable = [r for r in results if r.status == VULNERABLE]
    if vulnerable:
        rows.append(palette.red(
            "  🔥 Vulnerable hosts (verify, then report responsibly):"))
        for result in vulnerable:
            target = result.cname_chain[-1] if result.cname_chain else "-"
            rows.append(f"     {palette.red('›')} {palette.bold(result.host)}"
                        f"  {palette.dim('->')}  {palette.cyan(target)}"
                        f"  {palette.accent('[' + str(result.service) + ']')}")
        rows.append("")
    return "\n".join(rows)


def _csv_safe(value):
    """Neutralise spreadsheet formula injection in CSV cells.

    Hostnames and DNS-derived text are attacker-influenced; a cell starting
    with =, +, - or @ would execute as a formula when the report is opened
    in a spreadsheet.
    """
    if isinstance(value, str) and value.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def _md_safe(value) -> str:
    """Flatten attacker-influenced text for Markdown tables and headings."""
    text = str(value if value is not None else "")
    text = " ".join(text.splitlines())
    text = text.replace("|", "\\|").replace("`", "\\`")
    stripped = text.lstrip()
    if stripped.startswith("#"):
        # A detail starting with # must not become a Markdown heading.
        text = text[:len(text) - len(stripped)] + "\\" + stripped
    return text


def write_report(results: list[CheckResult], path: str | Path,
                 fmt: str | None = None, target: str | None = None) -> Path:
    path = Path(path)
    fmt = (fmt or path.suffix.lstrip(".") or "json").lower()
    summary = summarise(results)
    if fmt == "json":
        payload = {
            "tool": "OrphanDNS",
            "edition": "DNS Takeover Watch",
            "version": __version__,
            "author": "Muhammad Naseer",
            "target": target,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "results": [r.to_dict() for r in results],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif fmt == "csv":
        fields = ["host", "status", "service", "cname_chain", "http_status",
                  "final_url", "fingerprint", "weak_fingerprint",
                  "target_nxdomain", "confidence", "risk", "claimability",
                  "detail", "evidence", "claim_guidance", "remediation",
                  "checked_at"]
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for result in results:
                row = result.to_dict()
                row["cname_chain"] = " -> ".join(result.cname_chain)
                row["evidence"] = "; ".join(result.evidence)
                writer.writerow({key: _csv_safe(row.get(key))
                                 for key in fields})
    elif fmt == "txt":
        palette = Palette(enabled=False)
        text = "\n\n".join(render_result(r, palette) for r in results)
        text += "\n" + render_summary(results, palette)
        path.write_text(text, encoding="utf-8")
    elif fmt in ("md", "markdown"):
        lines = ["# OrphanDNS DNS Takeover Watch report", "",
                 f"Target: {_md_safe(target or 'host list')}", "",
                 "| Host | Status | Service | Confidence | Risk | Claimability | CNAME |",
                 "|---|---|---|---:|---|---|---|"]
        for r in results:
            chain = " -> ".join(r.cname_chain) or "-"
            lines.append(f"| {_md_safe(r.host)} | {r.status} | {_md_safe(r.service or '-')} | {r.confidence}% | {r.risk} | {r.claimability} | {_md_safe(chain)} |")
        lines += ["", "## Findings", ""]
        for r in results:
            if r.status in (VULNERABLE, POTENTIAL, ERROR):
                lines += [f"### {_md_safe(r.host)} ({r.status})", "",
                          _md_safe(r.detail), "",
                          f"- Evidence: {_md_safe('; '.join(r.evidence) or 'none')}",
                          f"- Claim guidance: {_md_safe(r.claim_guidance)}",
                          f"- Remediation: {_md_safe(r.remediation)}", ""]
        path.write_text("\n".join(lines), encoding="utf-8")
    elif fmt == "html":
        rows = "".join(
            f"<tr><td>{html.escape(r.host)}</td><td>{html.escape(r.status)}</td>"
            f"<td>{html.escape(r.service or '-')}</td><td>{r.confidence}%</td>"
            f"<td>{html.escape(r.risk)}</td><td>{html.escape(r.claimability)}</td>"
            f"<td>{html.escape(' -> '.join(r.cname_chain) or '-')}</td>"
            f"<td>{html.escape(r.detail)}</td></tr>" for r in results)
        doc = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
               "<meta name='viewport' content='width=device-width,initial-scale=1'>"
               "<title>OrphanDNS DNS Takeover Watch report</title>"
               "<style>body{font-family:Inter,system-ui,sans-serif;background:#070b16;color:#e8eefc;margin:0;padding:32px}"
               "table{border-collapse:collapse;width:100%;background:#0d1528}th,td{padding:10px;border-bottom:1px solid #22304f;text-align:left;vertical-align:top}"
               ".scroll{overflow-x:auto}caption{text-align:left;padding:10px;color:#9fb0cc}"
               "th{color:#37e6ff}h1{margin:0 0 8px}.muted{color:#9fb0cc}</style></head><body>"
               f"<h1>OrphanDNS DNS Takeover Watch</h1><p class='muted'>Target: {html.escape(str(target or 'host list'))} | "
               f"Generated: {datetime.now(timezone.utc).isoformat()}</p>"
               f"<p class='muted'>Vulnerable: {summary[VULNERABLE]} | Potential: {summary[POTENTIAL]} | "
               f"Not vulnerable: {summary[NOT_VULNERABLE]} | No CNAME: {summary[NO_CNAME]} | "
               f"Errors: {summary[ERROR]} | Total: {summary['TOTAL']}</p>"
               "<div class='scroll'><table><caption>Per-host takeover check results</caption>"
               "<thead><tr><th scope='col'>Host</th><th scope='col'>Status</th><th scope='col'>Service</th>"
               "<th scope='col'>Confidence</th><th scope='col'>Risk</th><th scope='col'>Claimability</th>"
               f"<th scope='col'>CNAME</th><th scope='col'>Detail</th></tr></thead><tbody>{rows}</tbody></table></div>"
               "<p class='muted'>Passive evidence only. OrphanDNS never claims resources. Verify manually and report responsibly.</p>"
               "</body></html>")
        path.write_text(doc, encoding="utf-8")
    elif fmt == "sarif":
        rules = [{"id": "orphandns/subdomain-takeover", "name": "SubdomainTakeover",
                  "shortDescription": {"text": "Dangling DNS record may allow subdomain takeover"},
                  "fullDescription": {"text": "CNAME points at an unclaimed or dangling third-party resource."},
                  "help": {"text": "Remove the dangling DNS record or reclaim the resource on the provider."}}]
        sarif_results = []
        for r in results:
            if r.status not in (VULNERABLE, POTENTIAL):
                continue
            sarif_results.append({
                "ruleId": "orphandns/subdomain-takeover",
                "level": "error" if r.status == VULNERABLE else "warning",
                "message": {"text": f"{r.host}: {r.detail}"},
                "locations": [{"physicalLocation": {"artifactLocation": {
                    "uri": f"https://{r.host}/"}}}],
                "properties": {"status": r.status, "service": r.service,
                               "confidence": r.confidence, "risk": r.risk,
                               "claimability": r.claimability,
                               "cname_chain": r.cname_chain, "evidence": r.evidence}})
        payload = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                   "runs": [{"tool": {"driver": {"name": "OrphanDNS", "version": __version__,
                             "informationUri": "https://github.com/solohackerzorg/orphandns",
                             "rules": rules}}, "results": sarif_results}]}
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        raise ValueError(f"unsupported report format: {fmt} (use json, csv, txt, md, html or sarif)")
    return path
