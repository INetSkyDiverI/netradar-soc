"""Test del motore di rilevamento su traffico sintetico."""

import random
import struct
import unittest

from builders import *  # noqa: F403

PORTS = list(range(20, 60))
OPEN_FLAGS = {"scan.null": 0, "scan.xmas": FIN | PSH | URG, "scan.fin": FIN, "scan.maimon": FIN | ACK, "scan.ack": ACK}

from builders import MAC_ME


def syn_scan(src=ATTACKER, dst=ME, ports=PORTS, window=1024, gap=0.01, start=T0, src_mac=MAC_ATT):
    return [tcp(src, 40000, dst, port, SYN, start + i * gap, window=window, options=MSS, src_mac=src_mac) for i, port in enumerate(ports)]


class ScanTests(unittest.TestCase):
    def test_syn_scan_signature(self):
        engine = new_engine()
        kinds = run(engine, syn_scan())
        self.assertIn("scan.syn", kinds)
        event = next(e for e in engine.found.values() if e["kind"] == "scan.syn")
        self.assertEqual(event["certainty"], "certa")
        self.assertEqual(event["src"], ATTACKER)
        self.assertGreaterEqual(event["risk"], 40)

    def test_old_probes_do_not_refresh_events(self):
        engine = new_engine()
        run(engine, syn_scan())
        event = next(e for e in engine.found.values() if e["kind"] == "scan.syn")
        before = (event["count"], event["last_seen"])
        run(engine, [tcp(ATTACKER, 40000, ME, 9000, SYN, T0 + 30, options=LINUX_OPTS)])
        run(engine, [udp(ATTACKER, 5000, GW, 123, b"x", T0 + 100)])
        self.assertLessEqual(event["last_seen"], T0 + 42)
        self.assertLessEqual(event["count"], before[0] + 2)

    def test_restarted_scan_notifies_again(self):
        engine = new_engine()
        calls = []
        engine.on_event = lambda e, is_new, again: calls.append((e["kind"], is_new, again)) if e["kind"] == "scan.syn" else None
        run(engine, syn_scan())
        first = len(calls)
        self.assertEqual(sum(new or again for _, new, again in calls), 1)
        run(engine, syn_scan(start=T0 + 40))        # stessa porta sorgente, dopo una pausa
        self.assertEqual(sum(again for _, _, again in calls[first:]), 1)

    def test_connect_scan(self):
        items = []
        for i, port in enumerate(PORTS):
            t, sport = T0 + i * .01, 41000 + i
            items += [tcp(ATTACKER, sport, ME, port, SYN, t, options=LINUX_OPTS),
                      tcp(ME, port, ATTACKER, sport, SYN | ACK, t + .001, src_mac=MAC_ME),
                      tcp(ATTACKER, sport, ME, port, ACK, t + .002),
                      tcp(ATTACKER, sport, ME, port, RST | ACK, t + .003)]
        self.assertIn("scan.connect", run(new_engine(), items))

    def test_closed_ports_are_ambiguous(self):
        items = []
        for i, port in enumerate(PORTS):
            items += [tcp(ATTACKER, 41000 + i, ME, port, SYN, T0 + i * .01, options=LINUX_OPTS),
                      tcp(ME, port, ATTACKER, 41000 + i, RST | ACK, T0 + i * .01 + .001, src_mac=MAC_ME)]
        engine = new_engine()
        self.assertIn("scan.tcp", run(engine, items))
        self.assertEqual(next(e for e in engine.found.values() if e["kind"] == "scan.tcp")["certainty"], "possibile")

    def test_flag_scans(self):
        for kind, flags in OPEN_FLAGS.items():
            with self.subTest(kind):
                items = [tcp(ATTACKER, 40000, ME, port, flags, T0 + i * .01, window=1024) for i, port in enumerate(PORTS)]
                self.assertEqual(run(new_engine(), items) & set(OPEN_FLAGS), {kind})

    def test_late_packets_of_old_connections_are_ignored(self):
        items = [tcp(ATTACKER, 50000 + i, ME, 8000 + i, ACK, T0 + i * .01) for i in range(40)]
        self.assertNotIn("scan.ack", run(new_engine(), items))

    def test_udp_scan(self):
        items = [udp(ATTACKER, 40000, ME, port, ts=T0 + i * .02) for i, port in enumerate(range(1000, 1040))]
        self.assertIn("scan.udp", run(new_engine(), items))

    def test_sctp_and_protocol_scan(self):
        self.assertIn("scan.sctp_init", run(new_engine(), [sctp(ATTACKER, 40000, ME, p, 1, T0 + p * .01) for p in PORTS]))
        self.assertIn("scan.sctp_cookie", run(new_engine(), [sctp(ATTACKER, 40000, ME, p, 10, T0 + p * .01) for p in PORTS]))
        items = [decode(ether(ipv4(ATTACKER, ME, n, b"\0" * 8)), T0 + i * .01) for i, n in enumerate(range(140, 160))]
        self.assertIn("scan.ipproto", run(new_engine(), items))

    def test_horizontal_and_slow(self):
        items = [tcp(ATTACKER, 40000, f"192.168.1.{h}", 445, SYN, T0 + h * .01, window=1024, options=MSS) for h in range(100, 130)]
        engine = new_engine()
        self.assertIn("scan.syn", run(engine, items))
        self.assertTrue(any("orizzontale" in line for e in engine.found.values() for line in e["evidence"]))
        slow = syn_scan(ports=list(range(1000, 1030)), gap=20)
        self.assertIn("scan.slow", run(new_engine(), slow))

    def test_distributed_and_decoy(self):
        sources = [f"192.168.1.{n}" for n in (70, 71, 72, 73)]
        decoy = [p for s in sources for p in syn_scan(src=s, ports=PORTS)]
        self.assertIn("scan.decoy", run(new_engine(), sorted(decoy, key=lambda p: p.ts)))
        split = [p for i, s in enumerate(sources) for p in syn_scan(src=s, ports=list(range(100 + i * 20, 120 + i * 20)))]
        self.assertIn("scan.distributed", run(new_engine(), sorted(split, key=lambda p: p.ts)))

    def test_host_discovery(self):
        arps = [arp(1, MAC_ATT, ATTACKER, f"192.168.1.{h}", T0 + h * .01) for h in range(2, 60)]
        self.assertIn("scan.arp", run(new_engine(), arps))
        pings = [icmp(ATTACKER, f"192.168.1.{h}", 8, ts=T0 + h * .01) for h in range(100, 130)]
        self.assertIn("scan.ping", run(new_engine(), pings))
        nmap = [icmp(ATTACKER, ME, 8), tcp(ATTACKER, 40000, ME, 443, SYN, window=1024, options=MSS),
                tcp(ATTACKER, 40000, ME, 80, ACK, window=1024), icmp(ATTACKER, ME, 13, payload=b"\0" * 12)]
        self.assertIn("scan.discovery", run(new_engine(), nmap))

    def test_os_version_nse(self):
        probes = [tcp(ATTACKER, 40000 + i, ME, 80, SYN, T0 + i * .1, window=w, options=b"\x03\x03\x0a\x01" + MSS)
                  for i, w in enumerate((1, 63, 4, 16, 512))]
        probes.append(tcp(ATTACKER, 40010, ME, 80, SYN | ECE | CWR, T0 + 1, window=3, options=MSS))
        self.assertIn("scan.os", run(new_engine(), probes))

        def talk(payloads):
            items = []
            for i, payload in enumerate(payloads):
                t, sport = T0 + i, 42000 + i
                items += [tcp(ATTACKER, sport, ME, 80, SYN, t, options=LINUX_OPTS),
                          tcp(ME, 80, ATTACKER, sport, SYN | ACK, t + .01, src_mac=MAC_ME),
                          tcp(ATTACKER, sport, ME, 80, ACK, t + .02),
                          tcp(ATTACKER, sport, ME, 80, PSH | ACK, t + .03, payload=payload)]
            return items

        self.assertIn("scan.version", run(new_engine(), talk([b"\r\n\r\n", b"HELP\r\n", b"GET / HTTP/1.0\r\n\r\n"])))
        nse = b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine)\r\n\r\n"
        self.assertIn("scan.nse", run(new_engine(), talk([nse])))
        self.assertEqual(run(new_engine(), talk([b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n"] * 3)), set())

    def test_fragmented_scan_is_reassembled(self):
        items = []
        for i, port in enumerate(PORTS):
            segment = tcp_segment(40000, port, SYN, window=1024, options=MSS)
            for offset, more in ((0, True), (8, True), (16, False)):
                chunk = segment[offset:offset + 8] if more else segment[offset:]
                frag = (0x2000 if more else 0) | offset // 8
                items.append(decode(ether(ipv4(ATTACKER, ME, 6, chunk, ident=100 + i, frag=frag)), T0 + i * .01))
        kinds = run(new_engine(), items)
        self.assertIn("scan.fragment", kinds)
        self.assertIn("scan.syn", kinds)

    def test_ipv6_scan(self):
        def v6(port, i):
            segment = tcp_segment(40000, port, SYN, window=1024, options=MSS)
            src, dst = bytes.fromhex("fe80" + "0" * 27 + "1"), bytes.fromhex("fe80" + "0" * 27 + "2")
            return decode(ether(struct.pack("!IHBB", 0x60000000, len(segment), 6, 64) + src + dst + segment, 0x86DD), T0 + i * .01)

        self.assertIn("scan.syn", run(new_engine(), [v6(p, i) for i, p in enumerate(PORTS)]))


class OpenConnectionTests(unittest.TestCase):
    def test_replies_on_connections_opened_earlier_are_not_a_scan(self):
        """Caso reale: TV Google Cast (porta 8009) e connessioni del PC aperte prima della cattura."""
        items = []
        for i in range(30):
            port, ts = 40000 + i, T0 + i * 16
            items.append(tcp(ATTACKER, 8009, ME, port, ACK, ts))
            items.append(tcp(ATTACKER, 8009, ME, port, ACK | PSH, ts + 1, payload=b"ping"))
            items.append(tcp(ME, port, ATTACKER, 8009, ACK | PSH, ts + 2, payload=b"pong", src_mac=MAC_ME))
            items.append(tcp(ATTACKER, 8009, ME, port, ACK, ts + 3))
        engine = new_engine()
        run(engine, items)
        self.assertEqual({e["kind"] for e in engine.found.values() if e["category"] == "nmap"}, set())

    def test_real_ack_scan_from_the_same_device_is_still_detected(self):
        talk = [tcp(ATTACKER, 8009, ME, 40000, ACK | PSH, T0, payload=b"ping"),
                tcp(ME, 40000, ATTACKER, 8009, ACK | PSH, T0 + .1, payload=b"pong", src_mac=MAC_ME)]
        scan = [tcp(ATTACKER, 50000, ME, port, ACK, T0 + 1 + i * .01) for i, port in enumerate(PORTS)]
        self.assertIn("scan.ack", run(new_engine(), talk + scan))


class SshTests(unittest.TestCase):
    def connections(self, count, gap, port=22, src=ATTACKER):
        return [tcp(src, 45000 + i, ME, port, SYN, T0 + i * gap, options=LINUX_OPTS) for i in range(count)]

    def test_repeated_attempts_are_not_called_failures(self):
        engine = new_engine()
        self.assertIn("ssh.attempts", run(engine, self.connections(20, 1)))
        self.assertNotIn("ssh.bruteforce", {e["kind"] for e in engine.found.values()})

    def test_few_connections_are_fine(self):
        self.assertEqual(run(new_engine(), self.connections(3, 5)), set())

    def test_intermittent(self):
        items = [tcp(ATTACKER, 45000 + b * 10 + i, ME, 22, SYN, T0 + b * 400 + i, options=LINUX_OPTS)
                 for b in range(4) for i in range(4)]
        self.assertIn("ssh.intermittent", run(new_engine(), items))

    def test_banner_on_unusual_port(self):
        items = [tcp(ATTACKER, 45000, ME, 2200, SYN, options=LINUX_OPTS),
                 tcp(ME, 2200, ATTACKER, 45000, SYN | ACK, src_mac=MAC_ME), tcp(ATTACKER, 45000, ME, 2200, ACK),
                 tcp(ME, 2200, ATTACKER, 45000, PSH | ACK, payload=b"SSH-2.0-OpenSSH_9.2\r\n", src_mac=MAC_ME)]
        self.assertIn("ssh.nonstandard", run(new_engine(), items))

    def test_auth_log_correlation(self):
        engine = new_engine()
        for i in range(8):
            engine.auth_event(T0 + i, False, "root", ATTACKER)
        engine.auth_event(T0 + 30, True, "root", ATTACKER)
        kinds = {e["kind"] for e in engine.found.values()}
        self.assertLessEqual({"ssh.bruteforce", "ssh.success_after_failures"}, kinds)
        success = next(e for e in engine.found.values() if e["kind"] == "ssh.success_after_failures")
        self.assertEqual(success["severity"], "CRITICAL")

    def test_spraying_and_distributed(self):
        engine = new_engine()
        for i in range(10):
            engine.auth_event(T0 + i, False, f"user{i}", ATTACKER)
        for i in range(5):
            engine.auth_event(T0 + 20 + i, False, "admin", f"203.0.113.{i + 1}")
        kinds = {e["kind"] for e in engine.found.values()}
        self.assertLessEqual({"ssh.spraying", "ssh.distributed"}, kinds)


class OwnTrafficTests(unittest.TestCase):
    def test_replies_to_our_ports_are_not_a_scan(self):
        ports = list(range(50000, 50040))
        ours = [udp(ME, port, "239.255.255.250", 1900, b"M-SEARCH", T0 + i * .01, src_mac=MAC_ME) for i, port in enumerate(ports)]
        replies = [udp(ATTACKER, 40000 + i, ME, port, b"x", T0 + 1 + i * .01) for i, port in enumerate(ports)]
        self.assertEqual(run(new_engine(), ours + replies), set())
        self.assertIn("scan.udp", run(new_engine(), replies))      # le stesse porte, mai usate, restano una scansione

    def test_short_udp_burst_is_not_a_flood(self):
        burst = [udp(ATTACKER, 443, ME, 9999, b"x" * 100, T0 + i * .0004) for i in range(2500)]
        self.assertNotIn("dos.udp", run(new_engine(), burst))

    def test_slow_probes_only_on_high_ports_are_a_suspicion(self):
        for first, certainty in ((1000, "probabile"), (30000, "possibile")):
            engine = new_engine()
            run(engine, syn_scan(ports=list(range(first, first + 30)), gap=20))
            self.assertEqual(next(e for e in engine.found.values() if e["kind"] == "scan.slow")["certainty"], certainty)


class AnomalyTests(unittest.TestCase):
    def test_floods(self):
        syn = [tcp(ATTACKER, 1024 + i, ME, 80, SYN, T0 + i * .001, options=LINUX_OPTS) for i in range(800)]
        self.assertIn("dos.syn", run(new_engine(), syn))
        flood = [udp(ATTACKER, 5000, ME, 9999, b"x" * 100, T0 + i * .0004) for i in range(10000)]
        self.assertIn("dos.udp", run(new_engine(), flood))
        pings = [icmp(ATTACKER, ME, 8, ts=T0 + i * .002) for i in range(600)]
        self.assertIn("dos.icmp", run(new_engine(), pings))

    def test_dns_tunnel_and_normal_dns(self):
        rng = random.Random(1)
        queries = [dns_query(ATTACKER, "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=40)) + ".evil.example", 16, T0 + i)
                   for i in range(60)]
        self.assertIn("dns.tunnel", run(new_engine(), queries))
        normal = [dns_query(ATTACKER, f"www{i % 5}.example.org", 1, T0 + i) for i in range(80)]
        self.assertEqual(run(new_engine(), normal), set())

    def test_arp_spoofing(self):
        items = [arp(2, MAC_GW, GW, ME, T0), arp(2, MAC_ATT, GW, ME, T0 + 5)]
        engine = new_engine()
        self.assertIn("arp.spoof", run(engine, items))
        self.assertEqual(next(iter(engine.found.values()))["severity"], "HIGH")

    def test_beacon_lateral_exfil(self):
        beacon = [tcp(ME, 50000 + i, "93.184.216.34", 4444, SYN, T0 + i * 60, src_mac=MAC_ME, options=LINUX_OPTS) for i in range(12)]
        self.assertIn("c2.beacon", run(new_engine(), beacon))
        lateral = [tcp(ATTACKER, 50000 + i, f"192.168.1.{i + 2}", 445, SYN, T0 + i, options=LINUX_OPTS) for i in range(8)]
        self.assertIn("lateral", run(new_engine(), lateral))
        data = [tcp(ME, 51000, "93.184.216.34", 443, SYN, src_mac=MAC_ME, options=LINUX_OPTS),
                tcp("93.184.216.34", 443, ME, 51000, SYN | ACK)]
        data += [tcp(ME, 51000, "93.184.216.34", 443, ACK | PSH, T0 + i * .01, src_mac=MAC_ME, payload=b"x" * 1400) for i in range(1000)]
        self.assertIn("exfil", run(new_engine(exfil_bytes=1_000_000), data))

    def test_malformed_and_land(self):
        self.assertIn("malformed", run(new_engine(), [tcp(ATTACKER, 1, ME, 2, SYN | FIN)]))
        self.assertIn("ip.spoof", run(new_engine(), [tcp("192.168.1.50", 80, "192.168.1.50", 80, SYN)]))

    def test_statistical_anomaly_is_not_absorbed(self):
        engine = new_engine(learning_minutes=1)
        items = [udp(ATTACKER, 40000, GW, 123, b"x", T0 + i) for i in range(600)]
        run(engine, items)
        mean = engine.baseline["pps"].mean
        burst = [udp(ATTACKER, 40000, GW, 123, b"x" * 1400, T0 + 700 + i * .002) for i in range(6000)]
        kinds = run(engine, burst)
        self.assertIn("anomaly.volume", kinds)
        self.assertLess(engine.baseline["pps"].mean, mean * 1.5)


class FalsePositiveTests(unittest.TestCase):
    def test_normal_browsing(self):
        items = []
        for i in range(60):
            t, sport, server = T0 + i * .5, 50000 + i, f"93.184.{i % 30}.{i + 1}"
            items += [tcp(ME, sport, server, 443, SYN, t, src_mac=MAC_ME, options=LINUX_OPTS),
                      tcp(server, 443, ME, sport, SYN | ACK, t + .02),
                      tcp(ME, sport, server, 443, ACK, t + .03, src_mac=MAC_ME),
                      tcp(ME, sport, server, 443, PSH | ACK, t + .04, src_mac=MAC_ME, payload=b"\x16\x03\x01hello"),
                      tcp(server, 443, ME, sport, PSH | ACK, t + .05, payload=b"\x16\x03\x03" + b"z" * 800),
                      tcp(ME, sport, server, 443, FIN | ACK, t + 2, src_mac=MAC_ME)]
        self.assertEqual(run(new_engine(), sorted(items, key=lambda p: p.ts)), set())

    def test_trusted_suppressed_and_own_discovery(self):
        self.assertEqual(run(new_engine(trusted_sources=[ATTACKER]), syn_scan()), set())
        engine = new_engine()
        engine.suppressed = {("scan.syn", ATTACKER, ME)}
        run(engine, syn_scan())
        self.assertTrue(all(e["false_positive"] for e in engine.found.values() if e["kind"] == "scan.syn"))
        engine = new_engine()
        engine.own_scan_until = T0 + 100
        self.assertEqual(run(engine, syn_scan(src=ME, dst=ATTACKER, src_mac=MAC_ME)), set())

    def test_local_scan_is_informational(self):
        engine = new_engine()
        run(engine, syn_scan(src=ME, dst=ATTACKER, src_mac=MAC_ME))
        self.assertTrue(engine.found)
        self.assertTrue(all(e["severity"] == "INFORMATION" for e in engine.found.values()))


class RobustnessTests(unittest.TestCase):
    def test_random_bytes_never_crash(self):
        rng = random.Random(5)
        engine = new_engine()
        base = [ether(ipv4(ATTACKER, ME, p, bytes(40))) for p in (1, 6, 17, 132)]
        for i in range(20000):
            frame = bytearray(rng.choice(base))
            for _ in range(rng.randint(1, 8)):
                frame[rng.randrange(12, len(frame))] = rng.randrange(256)
            if i % 5 == 0:
                frame = frame[:rng.randrange(len(frame))]
            packet = packets.decode(bytes(frame), T0 + i * .001, packets.DLT_EN10MB)
            if packet:
                engine.process(packet)


if __name__ == "__main__":
    unittest.main()
