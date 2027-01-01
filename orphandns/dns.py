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
    labels = [label for label in name.rstrip(".").split(".") if label]
    if not labels or len(name.rstrip(".")) > 253:
        raise ValueError("invalid DNS name")
    encoded = []
    for label in labels:
        raw = label.encode("idna")
        if not 1 <= len(raw) <= 63:
            raise ValueError("invalid DNS label length")
        encoded.append(struct.pack("B", len(raw)) + raw)
    qname = b"".join(encoded) + b"\x00"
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
        if length > 63:
            raise ValueError("invalid DNS label length")
        offset += 1
        if offset + length > len(data):
            raise ValueError("truncated DNS label")
        # DNS labels are attacker-influenced bytes; never let control
        # characters (terminal escapes, newlines) reach reports or stdout.
        text = data[offset:offset + length].decode("utf-8", "replace")
        labels.append("".join(ch if ch.isprintable() else "?" for ch in text))
        offset += length
    name = ".".join(labels)
    if len(name) > 253:
        raise ValueError("DNS name too long")
    return name, end


def parse_response(data: bytes, name: str,
                   expected_txid: int | None = None,
                   expected_qtype: int | None = None) -> DNSAnswer:
    if len(data) < 12:
        return DNSAnswer(name, 0, error="short DNS response")
    txid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    answer = DNSAnswer(name=name, qtype=0, rcode=flags & 0x000F)
    if expected_txid is not None and txid != expected_txid:
        answer.error = "DNS response transaction ID mismatch"
        return answer
    if not flags & 0x8000:
        answer.error = "DNS packet is not a response (QR bit clear)"
        return answer
    if flags & 0x7800:
        answer.error = "DNS response has a non-zero opcode"
        return answer
    if flags & 0x0200:
        # Truncated UDP answer: the records we need may be missing, so this
        # must never be read as "no CNAME". Caller retries / falls to DoH.
        answer.error = "truncated DNS response (TC bit set)"
        return answer
    wanted = name.strip().lower().rstrip(".")
    offset = 12
    records: list[tuple[str, int, str]] = []
    try:
        if qdcount != 1:
            raise ValueError("DNS response must echo exactly one question")
        qname, offset = _read_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("truncated DNS question")
        qtype, qclass = struct.unpack(">HH", data[offset:offset + 4])
        offset += 4
        # A packet answering a different question (stale, spoofed or a
        # resolver mix-up) must never produce a verdict for this host.
        if qname.lower().rstrip(".") != wanted or qclass != CLASS_IN:
            raise ValueError("DNS response question does not match the query")
        if expected_qtype is not None and qtype != expected_qtype:
            raise ValueError("DNS response question type does not match the query")
        for _ in range(ancount):
            rname, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                raise ValueError("truncated DNS record header")
            rtype, rclass, _ttl, rdlength = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            rdata_start = offset
            if rdata_start + rdlength > len(data):
                raise ValueError("truncated DNS record")
            if rclass == CLASS_IN:
                owner = rname.lower().rstrip(".")
                if rtype == TYPE_CNAME:
                    target, _ = _read_name(data, offset)
                    records.append((owner, rtype, target.rstrip(".").lower()))
                elif rtype == TYPE_A and rdlength == 4:
                    records.append((owner, rtype,
                                    socket.inet_ntoa(data[offset:offset + 4])))
                elif rtype == TYPE_AAAA and rdlength == 16:
                    records.append((owner, rtype, socket.inet_ntop(
                        socket.AF_INET6, data[offset:offset + 16])))
            offset = rdata_start + rdlength
    except (ValueError, struct.error, IndexError, OSError) as exc:
        answer.error = f"DNS parse error: {exc}"
        return answer
    # Only records owned by the queried name, or reached through its CNAME
    # chain inside this answer, count. Unrelated records a resolver (or a
    # spoofed packet) stuffed into the answer section are ignored.
    cname_map = {owner: value for owner, rtype, value in records
                 if rtype == TYPE_CNAME}
    reachable = {wanted}
    current = wanted
    while current in cname_map:
        target = cname_map[current]
        if target in reachable:
            break
        answer.cnames.append(target)
        reachable.add(target)
        current = target
    for owner, rtype, value in records:
        if rtype in (TYPE_A, TYPE_AAAA) and owner in reachable \
                and value not in answer.addresses:
            answer.addresses.append(value)
    return answer


class DNSResolver:
    """Queries public resolvers directly; falls through on timeout."""

    def __init__(self, servers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9"),
                 timeout: float = 4.0, doh_fallback: bool = True):
        self.servers = servers
        self.timeout = timeout
        self.doh_fallback = doh_fallback
        self._udp_blocked = False
        self._server_ips: dict[str, str] = {}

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
        try:
            rcode = int(payload.get("Status", 0))
        except (TypeError, ValueError):
            rcode = 0
        answer = DNSAnswer(name, qtype, rcode=rcode)
        # Same validation as the UDP path: only records owned by the
        # queried name, or reached through its CNAME chain inside this
        # answer, count. Unrelated records are ignored, not trusted.
        wanted = name.strip().lower().rstrip(".")
        records: list[tuple[str, int, str]] = []
        for record in payload.get("Answer") or []:
            if not isinstance(record, dict):
                continue
            owner = str(record.get("name", "")).strip().lower().rstrip(".")
            data = str(record.get("data", "")).strip()
            if not owner or not all(ch.isprintable() and not ch.isspace()
                                    for ch in owner):
                continue
            if record.get("type") == TYPE_CNAME:
                target = data.rstrip(".").lower()
                if target and all(ch.isprintable() and not ch.isspace()
                                  for ch in target):
                    records.append((owner, TYPE_CNAME, target))
            elif record.get("type") in (TYPE_A, TYPE_AAAA):
                try:
                    socket.inet_pton(
                        socket.AF_INET if record.get("type") == TYPE_A
                        else socket.AF_INET6, data)
                except OSError:
                    continue
                records.append((owner, record["type"], data))
        cname_map = {owner: value for owner, rtype, value in records
                     if rtype == TYPE_CNAME}
        reachable = {wanted}
        current = wanted
        while current in cname_map:
            target = cname_map[current]
            if target in reachable:
                break
            answer.cnames.append(target)
            reachable.add(target)
            current = target
        for owner, rtype, value in records:
            if rtype in (TYPE_A, TYPE_AAAA) and owner in reachable \
                    and value not in answer.addresses:
                answer.addresses.append(value)
        return answer

    def query(self, name: str, qtype: int = TYPE_CNAME) -> DNSAnswer:
        name = name.strip().lower().rstrip(".")
        try:
            packet, txid = build_query(name, qtype)
        except (ValueError, UnicodeError) as exc:
            return DNSAnswer(name, qtype, error=f"invalid DNS name: {exc}")
        last_error = None
        servers = () if self._udp_blocked else self.servers
        for server in servers:
            try:
                # --dns-server may be a hostname; replies carry an IP, so
                # resolve first or every answer looks like a stranger's.
                server_ip = self._server_ips.get(server)
                if server_ip is None:
                    server_ip = socket.gethostbyname(server)
                    self._server_ips[server] = server_ip
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(packet, (server_ip, 53))
                    # Ignore packets that are not from the resolver we asked
                    # or do not carry our transaction ID (spoofed / stray).
                    for _ in range(5):
                        data, addr = sock.recvfrom(4096)
                        if addr[0] != server_ip or addr[1] != 53:
                            continue
                        answer = parse_response(data, name,
                                                expected_txid=txid,
                                                expected_qtype=qtype)
                        if answer.error and "transaction ID" in answer.error:
                            continue
                        break
                    else:
                        raise OSError("no valid DNS response from resolver")
                answer.qtype = qtype
                if answer.error:
                    # Parse failure / truncation: try the next resolver,
                    # then DoH, instead of reporting a false verdict.
                    last_error = answer.error
                    continue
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
        # Query one hop past the cap: a chain of exactly max_hops that
        # then terminates is valid, and only a further CNAME proves the
        # chain is too long (rather than falsely calling it a loop).
        for _ in range(max_hops + 1):
            final = self.query(current, TYPE_CNAME)
            if final.error or not final.cnames:
                break
            target = final.cnames[0]
            if target in seen:
                final.error = "CNAME loop detected; verdict unknown"
                break
            if len(chain) >= max_hops:
                final.error = (f"CNAME chain longer than {max_hops} hops; "
                               "verdict unknown")
                break
            chain.append(target)
            seen.add(target)
            current = target
        return chain, final

    def resolves(self, name: str, _depth: int = 0) -> DNSAnswer:
        """Address answer for a name (used to spot dangling targets).

        Checks A first, then AAAA, so an IPv6-only target is not mistaken
        for a dangling one.
        """
        answer = self.query(name, TYPE_A)
        if answer.error or answer.nxdomain or answer.addresses:
            return answer
        if answer.cnames:
            # The target was re-pointed since the chain walk; follow the
            # CNAME in this answer instead of reporting NODATA.
            if _depth >= 4:
                return DNSAnswer(name, TYPE_A,
                                 error="CNAME chain too long while resolving")
            return self.resolves(answer.cnames[0], _depth + 1)
        v6 = self.query(name, TYPE_AAAA)
        if v6.addresses:
            answer.addresses = v6.addresses
        elif v6.cnames and not v6.error and not v6.nxdomain:
            if _depth >= 4:
                return DNSAnswer(name, TYPE_AAAA,
                                 error="CNAME chain too long while resolving")
            return self.resolves(v6.cnames[0], _depth + 1)
        elif v6.error or v6.rcode not in (0, 3):
            return v6
        return answer
