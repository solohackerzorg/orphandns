"""Loading subdomain lists from .txt files and directories."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

# Underscore labels (_dmarc.example.com) are valid CNAME owners; the
# final label stays a plain DNS label.
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)"
    r"(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*"
    r"\.(?!-)[a-z0-9-]{1,63}(?<!-)$")


def clean_hostname(raw: str) -> str | None:
    """Turn a messy list line into a hostname, or None if it is not one."""
    value = raw.strip().strip(",;\"'")
    if not value or value.startswith("#"):
        return None
    # Inline comments and trailing notes.
    value = value.split("#", 1)[0].strip()
    value = value.split()[0] if value.split() else ""
    value = value.strip(",;\"'")
    if "://" in value:
        value = urlparse(value).hostname or ""
    value = value.split("/", 1)[0].split(":", 1)[0]
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]  # one wildcard label only, not "**.." garbage
    if not value or value.replace(".", "").isdigit():
        return None  # bare IP addresses have no CNAME to check
    try:
        value = value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    return value if _HOST_RE.match(value) else None


def parse_host_lines(lines) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for line in lines:
        # Strip comments before splitting, otherwise hosts mentioned in a
        # comment ("# old.example.com removed") leak into the check list.
        uncommented = str(line).split("#", 1)[0]
        for chunk in re.split(r"[,\s;]+", uncommented):
            host = clean_hostname(chunk)
            if host and host not in seen:
                seen.add(host)
                hosts.append(host)
    return hosts


def load_list_file(path: str | Path) -> list[str]:
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    return parse_host_lines(text.splitlines())


def load_directory(path: str | Path, recursive: bool = False) -> tuple[list[str], list[Path]]:
    """Read every .txt file in a directory and merge the hostnames."""
    folder = Path(path)
    if not folder.is_dir():
        raise NotADirectoryError(f"not a directory: {folder}")
    pattern = "**/*.txt" if recursive else "*.txt"
    files = sorted(folder.glob(pattern))
    hosts: list[str] = []
    seen: set[str] = set()
    for file in files:
        for host in load_list_file(file):
            if host not in seen:
                seen.add(host)
                hosts.append(host)
    return hosts, files


def dedupe(hosts) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for host in hosts:
        cleaned = clean_hostname(str(host))
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def belongs_to(host: str, root_domain: str) -> bool:
    def normalise(name: str) -> str:
        name = name.strip().lower().rstrip(".")
        try:
            return name.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return name
    root = normalise(root_domain)
    host = normalise(host)
    return host == root or host.endswith("." + root)
