"""Bağımlılıksız küçük DNS istemcisi: TXT ve MX sorguları (UDP, kesilirse TCP)."""
from __future__ import annotations

import random
import socket
import struct

TYPES = {"TXT": 16, "MX": 15}


class DNSError(Exception):
    pass


def _qname(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    return b"".join(bytes([len(p)]) + p.encode("idna") for p in labels if p) + b"\0"


def _read_name(buf: bytes, off: int) -> tuple[str, int]:
    """Sıkıştırma işaretçilerini izleyerek bir alan adı okur; adı ve sonraki ofseti döndürür."""
    labels, end, jumped = [], off, False
    for _ in range(128):  # işaretçi döngüsüne karşı sınır
        n = buf[off]
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off, jumped = ((n & 0x3F) << 8) | buf[off + 1], True
            continue
        if n == 0:
            return ".".join(labels), (end if jumped else off + 1)
        labels.append(buf[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    raise DNSError("bozuk yanıt")


def _exchange(packet: bytes, server: str, timeout: float) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (server, 53))
        data = s.recv(4096)
    if struct.unpack(">H", data[2:4])[0] & 0x0200:  # TC: kesildi, TCP ile tekrar
        with socket.create_connection((server, 53), timeout) as s:
            s.sendall(struct.pack(">H", len(packet)) + packet)
            size = struct.unpack(">H", s.recv(2))[0]
            data = b""
            while len(data) < size:
                chunk = s.recv(size - len(data))
                if not chunk:
                    break
                data += chunk
    return data


def query(name: str, qtype: str, server: str = "1.1.1.1", timeout: float = 3.0) -> list[str]:
    """Kayıtları metin olarak döndürür. Kayıt yoksa ya da ad yoksa boş liste."""
    tid = random.randint(0, 0xFFFF)
    packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _qname(name) \
        + struct.pack(">HH", TYPES[qtype], 1)
    try:
        buf = _exchange(packet, server, timeout)
    except OSError as e:
        raise DNSError(f"{server} yanıt vermedi: {e}") from e

    rid, flags, qd, an = struct.unpack(">HHHH", buf[:8])
    if rid != tid:
        raise DNSError("yanıt kimliği uyuşmuyor")
    rcode = flags & 0xF
    if rcode == 3:  # NXDOMAIN
        return []
    if rcode != 0:
        raise DNSError(f"DNS hata kodu {rcode}")

    off = 12
    for _ in range(qd):
        off = _read_name(buf, off)[1] + 4
    out: list[str] = []
    for _ in range(an):
        off = _read_name(buf, off)[1]
        rtype, _, _, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        rdata = buf[off:off + rdlen]
        if rtype == 16 and qtype == "TXT":
            parts, i = [], 0
            while i < len(rdata):
                parts.append(rdata[i + 1:i + 1 + rdata[i]].decode("utf-8", "replace"))
                i += 1 + rdata[i]
            out.append("".join(parts))
        elif rtype == 15 and qtype == "MX":
            out.append(_read_name(buf, off + 2)[0])
        off += rdlen
    return out
