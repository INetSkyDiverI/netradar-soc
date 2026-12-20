"""Decodifica dei pacchetti (Ethernet, ARP, IPv4/6, TCP, UDP, ICMP, SCTP, DNS).

I dati arrivano dalla rete e non sono fidati: ogni accesso controlla la lunghezza.
"""

from __future__ import annotations

import ipaddress
import socket
import struct

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 1, 2, 4, 8, 16, 32, 64, 128

DLT_NULL, DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL = 0, 1, 101, 113


class Packet:
    __slots__ = (
        "ts", "length", "src", "dst", "proto", "sport", "dport", "flags", "window", "options",
        "seq", "payload", "ttl", "src_mac", "dst_mac", "ip_version", "frag", "malformed",
        "icmp_type", "icmp_code", "arp_op", "arp_sha", "quoted",
    )

    def __init__(self, ts=0.0, length=0):
        self.ts = ts
        self.length = length
        self.src = self.dst = ""
        self.proto = ""            # TCP UDP ICMP ICMPv6 SCTP ARP IP-<n>
        self.sport = self.dport = 0
        self.flags = 0
        self.window = 0
        self.options = ()          # tipi di opzione TCP
        self.seq = 0
        self.payload = b""
        self.ttl = 0
        self.src_mac = self.dst_mac = ""
        self.ip_version = 0
        self.frag = None           # (offset, more, ident, protocollo) se frammentato
        self.malformed = ""        # descrizione dell'anomalia di formato
        self.icmp_type = self.icmp_code = -1
        self.arp_op = 0
        self.arp_sha = ""
        self.quoted = None         # (proto, dport) del pacchetto citato in un errore ICMP

    def flag_names(self):
        names = [n for bit, n in ((SYN, "SYN"), (ACK, "ACK"), (FIN, "FIN"), (RST, "RST"),
                                  (PSH, "PSH"), (URG, "URG"), (ECE, "ECE"), (CWR, "CWR")) if self.flags & bit]
        return "+".join(names) or "nessuno"


def mac_text(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def _ip4(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


def _ip6(raw: bytes) -> str:
    return str(ipaddress.IPv6Address(raw))


def decode(data: bytes, ts: float, linktype: int = DLT_EN10MB) -> Packet | None:
    packet = Packet(ts, len(data))
    try:
        if linktype == DLT_EN10MB:
            if len(data) < 14:
                return None
            packet.dst_mac, packet.src_mac = mac_text(data[0:6]), mac_text(data[6:12])
            ethertype, offset = struct.unpack_from("!H", data, 12)[0], 14
            while ethertype in (0x8100, 0x88A8) and len(data) >= offset + 4:
                ethertype, offset = struct.unpack_from("!H", data, offset + 2)[0], offset + 4
        elif linktype == DLT_NULL:
            if len(data) < 4:
                return None
            family = int.from_bytes(data[:4], "little")
            ethertype, offset = (0x0800 if family == 2 else 0x86DD), 4
        elif linktype == DLT_LINUX_SLL:
            if len(data) < 16:
                return None
            ethertype, offset = struct.unpack_from("!H", data, 14)[0], 16
        elif linktype == DLT_RAW:
            if not data:
                return None
            ethertype, offset = (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
        else:
            return None

        if ethertype == 0x0806:
            return _arp(packet, data[offset:])
        if ethertype == 0x0800:
            return _ipv4(packet, data[offset:])
        if ethertype == 0x86DD:
            return _ipv6(packet, data[offset:])
    except (struct.error, IndexError, OSError, ValueError):
        packet.malformed = "intestazione troncata o incoerente"
        return packet if packet.src else None
    return None


def _arp(packet, body):
    if len(body) < 28:
        return None
    packet.proto = "ARP"
    packet.arp_op = struct.unpack_from("!H", body, 6)[0]
    packet.arp_sha = mac_text(body[8:14])
    packet.src = _ip4(body[14:18])
    packet.dst = _ip4(body[24:28])
    return packet


def _ipv4(packet, body):
    if len(body) < 20:
        return None
    header = (body[0] & 0x0F) * 4
    packet.ip_version = 4
    packet.ttl = body[8]
    number = body[9]
    packet.src, packet.dst = _ip4(body[12:16]), _ip4(body[16:20])
    total = struct.unpack_from("!H", body, 2)[0]
    if header < 20 or header > len(body) or (total and total < header):
        packet.malformed = "lunghezza intestazione IPv4 non valida"
        packet.proto = f"IP-{number}"
        return packet
    flags_offset = struct.unpack_from("!H", body, 6)[0]
    offset, more = (flags_offset & 0x1FFF) * 8, bool(flags_offset & 0x2000)
    end = total if header <= total <= len(body) else len(body)
    segment = body[header:end]
    if offset or more:
        return _fragment(packet, number, segment, offset, more, struct.unpack_from("!H", body, 4)[0])
    return _transport(packet, number, segment)


def _fragment(packet, number, segment, offset, more, ident):
    """I frammenti vengono ricomposti dal motore prima di leggere il trasporto."""
    packet.frag = (offset, more, ident, number)
    packet.proto = "FRAG"
    packet.payload = segment
    return packet


def reassembled(first: Packet, number: int, segment: bytes) -> Packet:
    """Completa un pacchetto ricomposto."""
    first.frag = None
    first.payload = b""
    try:
        return _transport(first, number, segment)
    except (struct.error, IndexError):
        first.malformed = "frammenti incoerenti"
        return first


def _ipv6(packet, body):
    if len(body) < 40:
        return None
    packet.ip_version = 6
    packet.ttl = body[7]
    number = body[6]
    packet.src, packet.dst = _ip6(body[8:24]), _ip6(body[24:40])
    offset = 40
    for _ in range(8):
        if number in (0, 43, 60) and len(body) >= offset + 8:
            number, offset = body[offset], offset + (body[offset + 1] + 1) * 8
        elif number == 44 and len(body) >= offset + 8:
            field, ident = struct.unpack_from("!HI", body, offset + 2)
            number, offset = body[offset], offset + 8
            if field & 0xFFF9:
                return _fragment(packet, number, body[offset:], field & 0xFFF8, bool(field & 1), ident)
        else:
            break
    return _transport(packet, number, body[offset:])


def _transport(packet, number, segment):
    if number == 6:
        packet.proto = "TCP"
        if len(segment) < 20:
            packet.malformed = "intestazione TCP troncata"
            return packet
        packet.sport, packet.dport, packet.seq = struct.unpack_from("!HHI", segment, 0)
        header = (segment[12] >> 4) * 4
        packet.flags = segment[13]
        packet.window = struct.unpack_from("!H", segment, 14)[0]
        if header < 20 or header > len(segment):
            packet.malformed = "data offset TCP non valido"
            return packet
        options, i = [], 20
        while i < header:
            kind = segment[i]
            if kind == 0:
                break
            options.append(kind)
            if kind == 1:
                i += 1
                continue
            if i + 1 >= header or segment[i + 1] < 2:
                packet.malformed = "opzioni TCP non valide"
                break
            i += segment[i + 1]
        packet.options = tuple(options)
        packet.payload = segment[header:]
        if packet.flags & SYN and packet.flags & (FIN | RST):
            packet.malformed = "combinazione di flag TCP impossibile (" + packet.flag_names() + ")"
    elif number == 17:
        packet.proto = "UDP"
        if len(segment) < 8:
            packet.malformed = "intestazione UDP troncata"
            return packet
        packet.sport, packet.dport = struct.unpack_from("!HH", segment, 0)
        packet.payload = segment[8:]
    elif number in (1, 58):
        packet.proto = "ICMP" if number == 1 else "ICMPv6"
        if len(segment) < 4:
            packet.malformed = "messaggio ICMP troncato"
            return packet
        packet.icmp_type, packet.icmp_code = segment[0], segment[1]
        packet.payload = segment[8:]
        unreachable = 3 if number == 1 else 1
        if packet.icmp_type == unreachable:
            packet.quoted = _quoted(segment[8:], packet.ip_version)
    elif number == 132:
        packet.proto = "SCTP"
        if len(segment) >= 12:
            packet.sport, packet.dport = struct.unpack_from("!HH", segment, 0)
            if len(segment) >= 16:
                packet.icmp_type = segment[12]       # tipo del primo chunk
    else:
        packet.proto = f"IP-{number}"
        packet.payload = segment
    return packet


def _quoted(body, version):
    if version == 4 and len(body) >= 24:
        header = (body[0] & 0x0F) * 4
        if len(body) >= header + 4:
            return body[9], struct.unpack_from("!H", body, header + 2)[0]
    if version == 6 and len(body) >= 44:
        return body[6], struct.unpack_from("!H", body, 42)[0]
    return None


def dns_parse(payload: bytes):
    """Ritorna (is_response, rcode, [(nome, tipo)]) oppure None."""
    if len(payload) < 12:
        return None
    flags, count = struct.unpack_from("!HH", payload, 2)
    if count > 8:
        return None
    questions, offset = [], 12
    for _ in range(count):
        labels = []
        while True:
            if offset >= len(payload):
                return None
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length > 63 or offset + length > len(payload) or len(labels) > 60:
                return None
            labels.append(payload[offset:offset + length].decode("ascii", "replace"))
            offset += length
        if offset + 4 > len(payload):
            return None
        questions.append((".".join(labels).lower()[:253], struct.unpack_from("!H", payload, offset)[0]))
        offset += 4
    return bool(flags & 0x8000), flags & 0x0F, questions
