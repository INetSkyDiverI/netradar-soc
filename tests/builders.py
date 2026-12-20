"""Costruttori di frame Ethernet per i test (traffico sintetico, mai salvato come reale)."""

import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netradar import packets  # noqa: E402
from netradar.engine import Engine  # noqa: E402

ME, GW, ATTACKER = "192.168.1.10", "192.168.1.1", "192.168.1.66"
MAC_ME, MAC_GW, MAC_ATT = "02:00:00:00:00:10", "02:00:00:00:00:01", "02:00:00:00:00:66"
T0 = 1_800_000_000.0
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = (packets.FIN, packets.SYN, packets.RST, packets.PSH, packets.ACK, packets.URG,
                                          packets.ECE, packets.CWR)
MSS = b"\x02\x04\x05\xb4"
LINUX_OPTS = MSS + b"\x04\x02\x08\x0a" + b"\0" * 8 + b"\x01\x03\x03\x07"


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def ether(payload, ethertype=0x0800, src=MAC_ATT, dst=MAC_ME):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, data, ttl=64, ident=1, frag=0):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), ident, frag, ttl, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + data


def tcp_segment(sport, dport, flags, window=64240, options=b"", payload=b"", seq=1):
    options += b"\0" * (-len(options) % 4)
    offset = (20 + len(options)) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, offset << 4, flags, window, 0, 0) + options + payload


def udp_segment(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def decode(frame, ts):
    packet = packets.decode(frame, ts, packets.DLT_EN10MB)
    assert packet is not None, "frame non decodificato"
    return packet


def tcp(src, sport, dst, dport, flags, ts=T0, src_mac=MAC_ATT, **kwargs):
    return decode(ether(ipv4(src, dst, 6, tcp_segment(sport, dport, flags, **kwargs)), src=src_mac), ts)


def udp(src, sport, dst, dport, payload=b"", ts=T0, src_mac=MAC_ATT):
    return decode(ether(ipv4(src, dst, 17, udp_segment(sport, dport, payload)), src=src_mac), ts)


def icmp(src, dst, kind, code=0, payload=b"", ts=T0):
    return decode(ether(ipv4(src, dst, 1, struct.pack("!BBHI", kind, code, 0, 0) + payload)), ts)


def sctp(src, sport, dst, dport, chunk, ts=T0):
    data = struct.pack("!HHII", sport, dport, 0, 0) + struct.pack("!BBH", chunk, 0, 4)
    return decode(ether(ipv4(src, dst, 132, data)), ts)


def arp(op, sender_mac, sender_ip, target_ip, ts=T0):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(sender_mac) + socket.inet_aton(sender_ip) \
        + b"\0" * 6 + socket.inet_aton(target_ip)
    return decode(ether(body, 0x0806, src=sender_mac, dst="ff:ff:ff:ff:ff:ff"), ts)


def dns_query(src, name, qtype=1, ts=T0, dst=GW):
    payload = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        payload += bytes([len(label)]) + label.encode()
    payload += b"\0" + struct.pack("!HH", qtype, 1)
    return udp(src, 50000, dst, 53, payload, ts)


def new_engine(**rules):
    events = {}
    engine = Engine({"learning_minutes": 1, **rules}, local_ips={ME, "127.0.0.1"}, local_macs={MAC_ME}, gateways={GW},
                    on_event=lambda e, *_: events.__setitem__(e["id"], e))
    engine.found = events
    return engine


def run(engine, items):
    last = T0
    for packet in items:
        engine.process(packet)
        last = max(last, packet.ts)
    engine.tick(last + 1.1)
    engine.tick(last + 11.2)
    return {e["kind"] for e in engine.found.values()}
