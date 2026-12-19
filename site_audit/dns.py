"""Minimal DNS TXT lookups (UDP with TCP fallback), no third-party packages."""

from __future__ import annotations

import secrets
import socket
import struct

TXT = 16


class DNSError(Exception):
    pass


def nameservers(path: str = "/etc/resolv.conf") -> list[str]:
    servers = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
    except OSError:
        pass
    return servers or ["1.1.1.1", "8.8.8.8"]


def build_query(name: str, qtype: int = TXT, qid: int | None = None) -> tuple[int, bytes]:
    qid = secrets.randbelow(65536) if qid is None else qid
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise DNSError(f"bad label in {name!r}")
        qname += bytes([len(raw)]) + raw
    return qid, header + qname + b"\x00" + struct.pack(">HH", qtype, 1)


def _skip_name(data: bytes, offset: int) -> int:
    jumps = 0
    while True:
        if offset >= len(data):
            raise DNSError("truncated name")
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
        jumps += 1
        if jumps > 128:
            raise DNSError("name too long")


def parse_response(data: bytes, qid: int) -> tuple[int, bool, list[str]]:
    """Return (rcode, truncated, txt_records)."""
    if len(data) < 12:
        raise DNSError("short response")
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        raise DNSError("id mismatch")
    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qd):
        offset = _skip_name(data, offset) + 4
    records = []
    for _ in range(an):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            raise DNSError("truncated answer")
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        offset += rdlen
        if rtype != TXT:
            continue
        parts, i = [], 0
        while i < len(rdata):
            ln = rdata[i]
            parts.append(rdata[i + 1 : i + 1 + ln].decode("utf-8", errors="replace"))
            i += 1 + ln
        records.append("".join(parts))
    return rcode, truncated, records


def _udp(server: str, packet: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(65535)
        return data


def _tcp(server: str, packet: bytes, timeout: float) -> bytes:
    with socket.create_connection((server, 53), timeout=timeout) as sock:
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        head = sock.recv(2)
        if len(head) < 2:
            raise DNSError("no TCP length")
        (length,) = struct.unpack(">H", head)
        buf = b""
        while len(buf) < length:
            chunk = sock.recv(length - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf


def query_txt(name: str, timeout: float = 3.0) -> list[str] | None:
    """TXT records for name; [] when the name has none; None when DNS failed."""
    for server in nameservers()[:3]:
        try:
            qid, packet = build_query(name)
            rcode, truncated, records = parse_response(_udp(server, packet, timeout), qid)
            if truncated:
                rcode, _, records = parse_response(_tcp(server, packet, timeout), qid)
        except (OSError, DNSError):
            continue
        if rcode == 0:
            return records
        if rcode == 3:  # NXDOMAIN
            return []
    return None
