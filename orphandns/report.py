"""Terminal rendering and JSON / CSV / TXT report writers."""
from __future__ import annotations

import csv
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
    return (f"{icon} {pill} {palette.bold(result.host)} {service}\n"
            f"   {bar} {palette.dim('CNAME:')} {palette.cyan(chain)}\n"
            f"   {bar} {palette.dim(result.detail)}")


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
        row(palette.gradient("👻 OrphanDNS summary"), 20),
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
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_report(results: list[CheckResult], path: str | Path,
                 fmt: str | None = None, target: str | None = None) -> Path:
    path = Path(path)
    fmt = (fmt or path.suffix.lstrip(".") or "json").lower()
    summary = summarise(results)
    if fmt == "json":
        payload = {
            "tool": "OrphanDNS",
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
                  "final_url", "fingerprint", "target_nxdomain", "detail"]
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for result in results:
                row = result.to_dict()
                row["cname_chain"] = " -> ".join(result.cname_chain)
                writer.writerow({key: _csv_safe(row.get(key))
                                 for key in fields})
    elif fmt == "txt":
        palette = Palette(enabled=False)
        text = "\n\n".join(render_result(r, palette) for r in results)
        text += "\n" + render_summary(results, palette)
        path.write_text(text, encoding="utf-8")
    else:
        raise ValueError(f"unsupported report format: {fmt} (use json, csv or txt)")
    return path
