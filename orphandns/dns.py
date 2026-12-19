"""Minimal dependency-free DNS client (UDP) for CNAME / A lookups.

OrphanDNS deliberately avoids a dnspython dependency so it runs anywhere
Python 3.10+ runs. Only the record types the checker needs are parsed.
"""
from __future__ import annotations

import json
import secrets
import socket
import struct
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28
CLASS_IN = 1

RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
               4: "NOTIMP", 5: "REFUSED"}


@dataclass
class DNSAnswer:
    name: str
    qtype: int
    rcode: int = 0
    cnames: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def nxdomain(self) -> bool:
        return self.rcode == 3

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, f"RCODE{self.rcode}")


def build_query(name: str, qtype: int, txid: int | None = None) -> tuple[bytes, int]:
    txid = secrets.randbits(16) if txid is None else txid
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD set
    qname = b"".join(
        struct.pack("B", len(label)) + label.encode("idna")
        for label in name.rstrip(".").split(".") if label
    ) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, CLASS_IN), txid


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            hops += 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), end


def parse_response(data: bytes, name: str) -> DNSAnswer:
    if len(data) < 12:
        return DNSAnswer(name, 0, error="short DNS response")
    _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    answer = DNSAnswer(name=name, qtype=0, rcode=flags & 0x000F)
    offset = 12
    try:
        for _ in range(qdcount):
            _qname, offset = _read_name(data, offset)
            offset += 4
        for _ in range(ancount):
            _rname, offset = _read_name(data, offset)
            rtype, _rclass, _ttl, rdlength = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            rdata_start = offset
            if rtype == TYPE_CNAME:
                target, _ = _read_name(data, offset)
                answer.cnames.append(target.rstrip(".").lower())
            elif rtype == TYPE_A and rdlength == 4:
                answer.addresses.append(socket.inet_ntoa(data[offset:offset + 4]))
            elif rtype == TYPE_AAAA and rdlength == 16:
                answer.addresses.append(
                    socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16]))
            offset = rdata_start + rdlength
    except (ValueError, struct.error, IndexError) as exc:
        answer.error = f"DNS parse error: {exc}"
    return answer


class DNSResolver:
    """Queries public resolvers directly; falls through on timeout."""

    def __init__(self, servers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9"),
                 timeout: float = 4.0, doh_fallback: bool = True):
        self.servers = servers
        self.timeout = timeout
        self.doh_fallback = doh_fallback
        self._udp_blocked = False

    def _query_doh(self, name: str, qtype: int) -> DNSAnswer:
        """DNS-over-HTTPS fallback for networks that block UDP port 53."""
        type_name = {TYPE_A: "A", TYPE_CNAME: "CNAME",
                     TYPE_AAAA: "AAAA"}.get(qtype, str(qtype))
        endpoints = (
            "https://cloudflare-dns.com/dns-query?name={name}&type={type}",
            "https://dns.google/resolve?name={name}&type={type}",
        )
        payload = None
        last_exc: Exception | None = None
        for template in endpoints:
            url = template.format(name=urllib.parse.quote(name), type=type_name)
            request = urllib.request.Request(
                url, headers={"Accept": "application/dns-json"})
            try:
                with urllib.request.urlopen(
                        request, timeout=self.timeout + 4) as resp:
                    payload = json.loads(resp.read().decode("utf-8", "replace"))
                break
            except Exception as exc:  # try the next DoH provider
                last_exc = exc
        if payload is None:
            raise last_exc or OSError("DoH query failed")
        answer = DNSAnswer(name, qtype, rcode=int(payload.get("Status", 0)))
        for record in payload.get("Answer") or []:
            data = str(record.get("data", "")).strip()
            if record.get("type") == TYPE_CNAME:
                answer.cnames.append(data.rstrip(".").lower())
            elif record.get("type") in (TYPE_A, TYPE_AAAA):
                answer.addresses.append(data)
        return answer

    def query(self, name: str, qtype: int = TYPE_CNAME) -> DNSAnswer:
        name = name.strip().lower().rstrip(".")
        packet, _txid = build_query(name, qtype)
        last_error = None
        servers = () if self._udp_blocked else self.servers
        for server in servers:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(packet, (server, 53))
                    data, _addr = sock.recvfrom(4096)
                answer = parse_response(data, name)
                answer.qtype = qtype
                return answer
            except OSError as exc:
                last_error = str(exc)
                if isinstance(exc, PermissionError):
                    # UDP DNS is blocked on this network; remember it and
                    # go straight to DoH for every later query.
                    self._udp_blocked = True
                    break
                continue
        if self.doh_fallback:
            try:
                return self._query_doh(name, qtype)
            except Exception as exc:
                last_error = f"{last_error}; DoH fallback failed: {exc}"
        return DNSAnswer(name, qtype, error=last_error or "DNS query failed")

    def cname_chain(self, name: str, max_hops: int = 8) -> tuple[list[str], DNSAnswer]:
        """Follow CNAMEs hop by hop. Returns (chain, final answer)."""
        chain: list[str] = []
        current = name.strip().lower().rstrip(".")
        seen = {current}
        final = DNSAnswer(current, TYPE_CNAME)
        for _ in range(max_hops):
            final = self.query(current, TYPE_CNAME)
            if final.error or not final.cnames:
                break
            target = final.cnames[0]
            if target in seen:
                break
            chain.append(target)
            seen.add(target)
            current = target
        return chain, final

    def resolves(self, name: str) -> DNSAnswer:
        """A-record answer for a name (used to spot dangling targets)."""
        return self.query(name, TYPE_A)
