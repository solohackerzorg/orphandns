"""Terminal banner and colours for OrphanDNS.

True-colour (24-bit) gradient when the terminal supports it, clean ANSI
fallback otherwise, and plain text when colours are disabled / piped.
"""
from __future__ import annotations

import os
import sys

from . import __author__, __version__

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
ITALIC = "\033[3m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
MAGENTA = "\033[35m"
BLUE = "\033[34m"
WHITE = "\033[37m"

# Brand gradient: electric cyan -> violet -> hot magenta.
_GRADIENT = [(0, 229, 255), (64, 156, 255), (124, 77, 255),
             (191, 64, 255), (255, 64, 200)]


def colours_enabled(no_color: bool = False, stream=None) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    stream = stream or sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def truecolor_supported() -> bool:
    return os.environ.get("COLORTERM", "").lower() in {"truecolor", "24bit"}


def _lerp(a: tuple, b: tuple, t: float) -> tuple:
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def _gradient_colour(t: float) -> tuple:
    t = min(max(t, 0.0), 1.0) * (len(_GRADIENT) - 1)
    index = min(int(t), len(_GRADIENT) - 2)
    return _lerp(_GRADIENT[index], _GRADIENT[index + 1], t - index)


class Palette:
    def __init__(self, enabled: bool = True, truecolor: bool | None = None):
        self.enabled = enabled
        self.truecolor = truecolor_supported() if truecolor is None else truecolor

    def paint(self, text: str, *codes: str) -> str:
        if not self.enabled:
            return text
        return "".join(codes) + text + RESET

    def rgb(self, text: str, r: int, g: int, b: int, bold: bool = False) -> str:
        if not self.enabled:
            return text
        if not self.truecolor:
            return self.paint(text, CYAN, BOLD) if bold else self.paint(text, CYAN)
        prefix = f"\033[38;2;{r};{g};{b}m"
        if bold:
            prefix = BOLD + prefix
        return prefix + text + RESET

    def gradient(self, text: str, bold: bool = True) -> str:
        """Colour text character by character along the brand gradient."""
        if not self.enabled:
            return text
        if not self.truecolor:
            return self.paint(text, CYAN, BOLD) if bold else self.paint(text, CYAN)
        visible = [c for c in text if c != " "]
        total = max(len(visible) - 1, 1)
        out, seen = [], 0
        for char in text:
            if char == " ":
                out.append(char)
                continue
            r, g, b = _gradient_colour(seen / total)
            seen += 1
            out.append(f"\033[38;2;{r};{g};{b}m{char}")
        prefix = BOLD if bold else ""
        return prefix + "".join(out) + RESET

    def pill(self, text: str, bg: tuple, fg: tuple = (10, 10, 20)) -> str:
        """Status pill: dark text on a bright background block."""
        if not self.enabled:
            return f"[{text}]"
        if not self.truecolor:
            return self.paint(f" {text} ", BOLD, YELLOW)
        return (f"\033[48;2;{bg[0]};{bg[1]};{bg[2]}m"
                f"\033[38;2;{fg[0]};{fg[1]};{fg[2]}m{BOLD} {text} {RESET}")

    def cyan(self, text): return self.rgb(text, 0, 229, 255)
    def green(self, text): return self.rgb(text, 0, 230, 140)
    def yellow(self, text): return self.rgb(text, 255, 200, 40)
    def red(self, text): return self.rgb(text, 255, 70, 85, bold=True)
    def magenta(self, text): return self.rgb(text, 255, 64, 200)
    def blue(self, text): return self.rgb(text, 90, 160, 255)
    def bold(self, text): return self.paint(text, BOLD)
    def dim(self, text): return self.paint(text, DIM)
    def italic(self, text): return self.paint(text, ITALIC)
    def heading(self, text): return self.gradient(text)
    def accent(self, text): return self.rgb(text, 124, 77, 255, bold=True)


BANNER_ART = r"""
    ____             __                ____  _   _____
   / __ \____ ___  / /  ___ ____     / __ \/ | / / ___/
  / /_/ / __/ _ \/ _ \/ _ `/ _ \   / / / /  |/ /\__ \
  \____/_/ / .__/_//_/\_,_/_//_/  / /_/ / /|  /___/ /
          /_/                    /_____/_/ |_//____/
"""

_RULE = "─" * 68


def banner(palette: Palette | None = None) -> str:
    p = palette or Palette(colours_enabled())
    art = "\n".join(p.gradient(line) for line in BANNER_ART.strip("\n").splitlines())
    lines = [
        "",
        art,
        "",
        "        " + p.italic(p.magenta(
            "👻  Every orphaned subdomain tells a story. "
            "Find it before attackers do.")),
        "        " + p.dim(_RULE),
        f"        {p.gradient('OrphanDNS')} {p.cyan('v' + __version__)}"
        f"  {p.dim('|')}  {p.bold('Subdomain Takeover Checker')}",
        f"        Created by {p.accent(__author__)}"
        f"  {p.dim('|')}  {p.blue('github.com/solohackerzorg')}",
        "        " + p.dim("Auto subdomain discovery  •  CNAME analysis  •  "
                           "Fingerprint matching"),
        "        " + p.dim("Proxy rotation  •  User-Agent switcher  •  "
                           "JSON / CSV / TXT reports"),
        "        " + p.dim(_RULE),
        "        " + p.yellow(
            "⚠  Use only on domains you own or are authorised to test."),
        "",
    ]
    return "\n".join(lines)
