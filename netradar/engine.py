"""Motore di rilevamento ibrido: firme, comportamento, statistica, flussi, correlazione.

Il tempo e' quello dei pacchetti, cosi' l'analisi di un pcap equivale a quella dal vivo.
Il motore non e' thread-safe: chi lo usa serializza le chiamate.
"""

from __future__ import annotations

import ipaddress
import math
import uuid
from collections import Counter, defaultdict, deque
from functools import lru_cache

from . import catalog, packets
from .ml import Ewma, IsolationForest
from .packets import ACK, CWR, ECE, FIN, PSH, RST, SYN, URG, Packet

NMAP_SYN_WINDOWS = {1024, 2048, 3072, 4096}
ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}
SERVICE_PORTS = {53, 67, 68, 123, 137, 138, 443, 500, 1900, 3478, 4500, 5353, 5355}
COMMON_DEST_PORTS = {21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5228, 8080, 8443}
STEALTH = {"null", "fin", "xmas", "maimon"}
RESTART_GAP = 6.0      # pausa dopo la quale la stessa attivita' conta come "ripartita"
NSE_MARKS = (b"Nmap Scripting Engine", b"/nmaplowercheck", b"nmap.org/book/nse")
STRONG_VERSION_MARKS = (b"nice%20ports%2C/Tri%6Eity", b"OPTIONS sip:nm SIP", b"From: <sip:nm@nm>")
WEAK_VERSION_PROBES = (b"\r\n\r\n", b"GET / HTTP/1.0\r\n\r\n", b"HELP\r\n", b"OPTIONS / HTTP/1.0\r\n\r\n",
                       b"OPTIONS / RTSP/1.0\r\n\r\n")
MAX_PROBES, MAX_FLOWS, MAX_SOURCES = 6000, 40000, 4000
OWN_PORT_TTL = 900     # per quanto una porta usata da questo PC resta "nostra"
UDP_FLOOD_SECONDS = 3  # secondi oltre soglia (negli ultimi 5) prima di parlare di flood UDP
FEATURES = ["pacchetti", "byte", "connessioni", "destinazioni", "porte", "quota SYN", "quota UDP", "quota ICMP", "query DNS"]


@lru_cache(maxsize=8192)
def address_kind(ip: str) -> str:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if address.is_loopback:
        return "loopback"
    if address.is_multicast or ip == "255.255.255.255":
        return "multicast"
    if address.is_unspecified:
        return "unspecified"
    if address.is_private or address.is_link_local:
        return "private"
    return "public"


def is_internal(ip):
    return address_kind(ip) in ("private", "loopback")


def entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in Counter(text).values())


class Flow:
    __slots__ = ("client", "cport", "server", "sport", "proto", "start", "last", "synack", "established",
                 "refused", "half_open", "closed", "out_bytes", "in_bytes", "payloads")

    def __init__(self, packet):
        self.client, self.cport, self.server, self.sport = packet.src, packet.sport, packet.dst, packet.dport
        self.proto, self.start, self.last = packet.proto, packet.ts, packet.ts
        self.synack = self.established = self.refused = self.half_open = self.closed = False
        self.out_bytes = self.in_bytes = self.payloads = 0


class Probe:
    __slots__ = ("ts", "dst", "port", "kind", "nmap_syn", "flow", "ttl", "sport")

    def __init__(self, ts, dst, port, kind, nmap_syn=False, flow=None, ttl=0, sport=0):
        self.ts, self.dst, self.port, self.kind = ts, dst, port, kind
        self.nmap_syn, self.flow, self.ttl, self.sport = nmap_syn, flow, ttl, sport


class Engine:
    def __init__(self, rules=None, local_ips=(), local_macs=(), gateways=(), on_event=None):
        self.rules = dict(catalog.DEFAULT_RULES, **(rules or {}))
        self.local_ips = set(local_ips)
        self.local_macs = {m.upper() for m in local_macs}
        self.gateways = set(gateways)
        self.on_event = on_event or (lambda event, is_new, raised: None)
        self.suppressed: set = set()          # (kind, src, dst) marcati come falsi positivi
        self.own_scan_until = 0.0             # durante la discovery interna non ci auto-segnaliamo
        self.learning = True
        self.first_ts = None
        self.now = 0.0

        self.events: dict = {}                # (kind, src, dst) -> evento aperto
        self.by_source: dict = defaultdict(lambda: deque(maxlen=50))
        self.flows: dict = {}
        self.probes: dict = defaultdict(lambda: deque(maxlen=MAX_PROBES))
        self.dirty_sources: set = set()
        self.midstream: set = set()           # dati visti su connessioni di cui non si e' visto l'inizio
        self.own_ports: dict = {}             # (protocollo, porta) usata da questo PC -> ultimo invio
        self.flood_seconds: dict = {}         # (tipo, dst) -> secondi recenti oltre soglia
        self.analyzed: dict = {}              # sorgente -> istante dell'ultima sonda gia' valutata
        self.reported: dict = {}              # controllo lento -> istante dell'ultima prova segnalata
        self.ssh_endpoints: set = set()
        self.ssh_tries: dict = defaultdict(lambda: deque(maxlen=600))     # (src,dst,porta) -> ts
        self.auth: deque = deque(maxlen=5000)
        self.arp_table: dict = {}
        self.arp_requests: dict = defaultdict(lambda: deque(maxlen=1024))
        self.ip_protocols: dict = defaultdict(dict)
        self.os_marks: dict = defaultdict(dict)
        self.version_marks: dict = defaultdict(dict)
        self.fragments: dict = {}
        self.tiny_fragments: dict = defaultdict(lambda: deque(maxlen=200))
        self.dns_names: dict = defaultdict(dict)        # (src, dominio) -> {nome: ts}
        self.nxdomain: dict = defaultdict(lambda: deque(maxlen=400))
        self.beacons: dict = defaultdict(lambda: deque(maxlen=40))
        self.lateral: dict = defaultdict(dict)
        self.transfer: dict = defaultdict(lambda: [0, 0, 0.0])   # (locale, esterno) -> [out, in, inizio]
        self.known_destinations: set = set()

        self.second = 0
        self.rate: dict = defaultdict(lambda: [0, set(), set()])  # (tipo, dst) -> [n, sorgenti, porte]
        self.window_start = 0.0
        self.window: dict = defaultdict(self._new_window)
        self.baseline = {"pps": Ewma(), "bps": Ewma(), "conns": Ewma()}
        self.samples: deque = deque(maxlen=1500)
        self.forest = IsolationForest()
        self.forest_trained_at = 0.0
        self.last_periodic = 0.0
        self.quarantine_until = 0.0

        self.total_packets = 0
        self.total_bytes = 0
        self.bytes_in = 0
        self.bytes_out = 0

    @staticmethod
    def _new_window():
        return {"packets": 0, "bytes": 0, "conns": 0, "dsts": set(), "ports": set(), "syn": 0, "udp": 0, "icmp": 0, "dns": 0}

    # ================================================================ eventi

    def emit(self, kind, src="", dst="", *, sport=0, dport=0, proto="", packets_count=1, evidence=(),
             reason="", certainty="probabile", ports=(), bonus=0):
        if src in self.rules["trusted_sources"]:
            return None
        name, category, base, mitigation = catalog.CATALOG[kind]
        key = (kind, src, dst)
        event = self.events.get(key)
        is_new = event is None or self.now - event["last_seen"] > self.rules["event_merge_s"]
        if is_new:
            event = {"id": uuid.uuid4().hex[:16], "kind": kind, "name": name, "category": category, "src": src,
                     "dst": dst, "sport": sport, "dport": dport, "proto": proto, "first_seen": self.now,
                     "last_seen": self.now, "count": 0, "packets": 0, "evidence": [], "reason": reason,
                     "certainty": certainty, "risk": 0, "severity": "NORMAL", "mitigation": mitigation,
                     "ports": [], "related": [], "false_positive": key in self.suppressed}
            self.events[key] = event
        restarted = not is_new and self.now - event["last_seen"] > RESTART_GAP
        event["last_seen"] = self.now
        event["count"] += 1
        event["packets"] = max(event["packets"], packets_count)
        event["reason"] = reason or event["reason"]
        event["certainty"] = certainty
        event["sport"], event["dport"] = sport or event["sport"], dport or event["dport"]
        if ports:
            event["ports"] = sorted(set(event["ports"]) | set(ports))[:1024]
        for line in evidence:
            prefix = line.split(":")[0]
            event["evidence"] = [e for e in event["evidence"] if e.split(":")[0] != prefix]
            event["evidence"].append(line)
        event["evidence"] = event["evidence"][-14:]

        previous = event["severity"]
        event["risk"] = max(event["risk"], self._risk(event, base, bonus))
        event["severity"] = catalog.severity_for(event["risk"])
        raised = catalog.SEVERITIES.index(event["severity"]) > catalog.SEVERITIES.index(previous)
        if is_new:
            self.by_source[src].append(event)
        # Il terzo argomento chiede di avvisare di nuovo: gravita' salita o attivita' ripartita.
        self.on_event(event, is_new, not is_new and (raised or restarted))
        return event

    def _risk(self, event, base, bonus):
        risk = base + bonus + min(12, int(math.log2(max(1, event["count"])) * 3))
        if event["certainty"] == "possibile":
            risk -= 10
        elif event["certainty"] == "certa":
            risk += 4
        related = [o for o in self.by_source.get(event["src"], ())
                   if o is not event and o["kind"] != event["kind"] and self.now - o["last_seen"] < 1800
                   and not o["false_positive"]]
        if related:
            event["related"] = [o["id"] for o in related][-8:]
            categories = {o["category"] for o in related} | {event["category"]}
            risk += 8
            if "nmap" in categories and ("ssh" in categories or "lateral" in {o["kind"] for o in related} | {event["kind"]}):
                risk += 12
        if event["dst"] in self.gateways or event["dst"] in self.local_ips:
            risk += 4
        if event["src"] in self.local_ips:
            risk = min(risk, 18)   # attivita' originata da questo PC: informativa
        return max(1, min(100, risk))

    # ================================================================ ingresso

    def process(self, packet: Packet):
        self.now = max(self.now, packet.ts)
        if self.first_ts is None:
            self.first_ts = self.window_start = self.last_periodic = packet.ts
        self.total_packets += 1
        self.total_bytes += packet.length
        if packet.src in self.local_ips:
            self.bytes_out += packet.length
        else:
            self.bytes_in += packet.length

        if packet.frag:
            packet = self._reassemble(packet)
            if packet is None:
                self.tick(self.now)
                return
        self.tick(self.now)

        if packet.proto == "ARP":
            self._arp(packet)
            return
        source_kind = address_kind(packet.src)
        self._account(packet)
        self._sanity(packet, source_kind)
        if source_kind in ("unspecified", "multicast"):
            return
        if packet.src in self.local_ips:
            # Gli RST non contano: li manda anche una porta chiusa a chi la sta scandendo.
            if packet.proto == "UDP" or (packet.proto == "TCP" and not packet.flags & RST):
                self.own_ports[(packet.proto, packet.sport)] = self.now
            if self.now < self.own_scan_until:
                return
        if packet.proto == "TCP":
            self._tcp(packet)
        elif packet.proto == "UDP":
            self._udp(packet)
        elif packet.proto in ("ICMP", "ICMPv6"):
            self._icmp(packet)
        elif packet.proto == "SCTP":
            self._sctp(packet)
        elif packet.proto.startswith("IP-"):
            self._other_protocol(packet)

    def _account(self, p):
        if not is_internal(p.src):
            return
        window = self.window[p.src]
        window["packets"] += 1
        window["bytes"] += p.length
        if address_kind(p.dst) not in ("multicast",):
            window["dsts"].add(p.dst)
        if p.proto == "TCP" and p.flags & SYN and not p.flags & ACK:
            window["syn"] += 1
            window["conns"] += 1
            window["ports"].add(p.dport)
        elif p.proto == "UDP":
            window["udp"] += 1
            if p.dport == 53:
                window["dns"] += 1
        elif p.proto.startswith("ICMP"):
            window["icmp"] += 1

    def _sanity(self, p, source_kind):
        if p.malformed:
            self.emit("malformed", p.src, p.dst, dport=p.dport, proto=p.proto, certainty="certa",
                      evidence=[f"Difetto: {p.malformed}"], reason="Il pacchetto viola il formato del protocollo.")
        if p.src == p.dst and source_kind != "loopback" and p.src not in self.local_ips:
            self.emit("ip.spoof", p.src, p.dst, proto=p.proto, certainty="probabile",
                      evidence=["Indirizzi: sorgente identica alla destinazione (attacco LAND)"],
                      reason="Un host non invia pacchetti a se stesso attraverso la rete.")
        if p.src in self.local_ips and source_kind != "loopback" and self.local_macs and p.src_mac \
                and p.src_mac not in self.local_macs:
            self.emit("ip.spoof", p.src, p.dst, proto=p.proto, certainty="probabile",
                      evidence=[f"MAC: il nostro IP arriva dal MAC estraneo {p.src_mac}"],
                      reason="Un altro dispositivo usa l'indirizzo di questo computer.")

    def _reassemble(self, p):
        offset, more, ident, number = p.frag
        if offset == 0 and number == 6 and len(p.payload) < 20:
            queue = self.tiny_fragments[p.src]
            queue.append(p.ts)
            recent = sum(1 for t in queue if p.ts - t < 60)
            if recent >= 3:
                self.emit("scan.fragment", p.src, p.dst, proto="TCP", packets_count=recent, certainty="probabile",
                          evidence=[f"Frammenti: {recent} intestazioni TCP spezzate in un minuto"],
                          reason="Spezzare l'intestazione TCP e' una tecnica di evasione (nmap -f).")
        key = (p.src, p.dst, ident, number)
        entry = self.fragments.get(key)
        if entry is None:
            if len(self.fragments) > 512:
                self.fragments.clear()
            entry = self.fragments[key] = {"parts": {}, "total": None, "first": p, "ts": p.ts}
        entry["parts"][offset] = p.payload[:4096]
        if not more:
            entry["total"] = offset + len(p.payload)
        if entry["total"] is None or entry["total"] > 8192:
            return None
        data, position = b"", 0
        while position < entry["total"]:
            part = entry["parts"].get(position)
            if not part:
                return None
            data += part
            position += len(part)
        del self.fragments[key]
        return packets.reassembled(entry["first"], number, data)

    # ================================================================ TCP

    def _tcp(self, p):
        key = (p.src, p.sport, p.dst, p.dport)
        reverse = (p.dst, p.dport, p.src, p.sport)
        flow = self.flows.get(key)
        backward = self.flows.get(reverse)
        flags = p.flags & (FIN | SYN | RST | PSH | ACK | URG)
        self._os_signature(p, flags)

        if flags == (SYN | ACK):
            if backward:
                backward.synack = True
                backward.last = p.ts
            return
        if flags == SYN:
            if p.src not in self.local_ips:
                self._count_rate("syn", p)
            if flow is None or (not flow.established and p.ts - flow.start > 10):
                if len(self.flows) >= MAX_FLOWS:
                    self.flows.clear()
                flow = self.flows[key] = Flow(p)
                nmap_syn = p.window in NMAP_SYN_WINDOWS and p.options == (2,)
                self._add_probe(p, "syn", nmap_syn=nmap_syn, flow=flow)
                self._new_connection(p)
            return

        if flow is not None:            # pacchetto del client di un flusso noto
            flow.last = p.ts
            flow.out_bytes += len(p.payload)
            if flags & RST:
                if flow.synack and not flow.established:
                    flow.half_open = True
                flow.closed = True
            elif flags & ACK and flow.synack:
                flow.established = True
            if flags & FIN:
                flow.closed = True
            if p.payload:
                flow.payloads += 1
                self._payload(p, flow, from_client=True)
            self._transfer(p.src, p.dst, len(p.payload), 0)
            return
        if backward is not None:        # risposta del server
            backward.last = p.ts
            backward.in_bytes += len(p.payload)
            if flags & RST and not backward.established:
                backward.refused = True
            if p.payload:
                self._payload(p, backward, from_client=False)
            self._transfer(p.dst, p.src, 0, len(p.payload))
            return

        # Nessun flusso noto: flag che non aprono connessioni.
        if flags & RST:
            return
        if flags not in (0, FIN | PSH | URG) and self._own_port(p):
            return                      # coda di una connessione aperta da questo PC
        if flags & ACK and p.payload:
            if reverse in self.midstream:
                return self._adopt(p, key)
            if len(self.midstream) >= MAX_FLOWS:
                self.midstream.clear()
            self.midstream.add(key)
        if flags == 0:
            self._add_probe(p, "null")
        elif flags == (FIN | PSH | URG):
            self._add_probe(p, "xmas")
        elif p.sport < 1024 or p.sport in (8080, 8443):
            return                      # traffico di server per connessioni aperte prima della cattura
        elif flags == FIN:
            self._add_probe(p, "fin")
        elif flags == (FIN | ACK) and not p.payload:
            self._add_probe(p, "maimon")
        elif flags == ACK and not p.payload:
            self._add_probe(p, "ack")

    def _own_port(self, p) -> bool:
        """Vero se il pacchetto arriva su una porta che questo PC sta usando: e' una risposta, non una sonda."""
        return p.dst in self.local_ips and self.now - self.own_ports.get((p.proto, p.dport), float("-inf")) < OWN_PORT_TTL

    def _adopt(self, p, key):
        """Dati nei due sensi: e' una connessione aperta prima che la cattura la vedesse, non una scansione.

        Chi scandisce manda pacchetti a cui il bersaglio risponde al massimo con un RST, mai con altri dati.
        """
        flow = self.flows[key] = Flow(p)
        flow.synack = flow.established = True
        self.midstream.discard((p.dst, p.dport, p.src, p.sport))
        for src, sport, dst, dport in (key, (p.dst, p.dport, p.src, p.sport)):
            queue = self.probes.get(src)
            if queue:          # toglie i pacchetti di questa connessione gia' contati come sonde
                kept = [x for x in queue if not (x.flow is None and x.dst == dst and x.port == dport and x.sport == sport)]
                queue.clear()
                queue.extend(kept)

    def _add_probe(self, p, kind, port=None, **extra):
        if len(self.probes) >= MAX_SOURCES and p.src not in self.probes:
            return
        self.probes[p.src].append(Probe(p.ts, p.dst, p.dport if port is None else port, kind, ttl=p.ttl, sport=p.sport, **extra))
        self.dirty_sources.add(p.src)

    def _new_connection(self, p):
        src_local, dst_internal = p.src in self.local_ips or is_internal(p.src), is_internal(p.dst)
        if src_local and not dst_internal:
            self.beacons[(p.src, p.dst, p.dport)].append(p.ts)
            if p.dport not in COMMON_DEST_PORTS and (p.dst, p.dport) not in self.known_destinations:
                if not self.learning:
                    self.emit("dest.unusual", p.src, p.dst, dport=p.dport, sport=p.sport, proto="TCP", certainty="possibile",
                              evidence=[f"Destinazione: {p.dst}:{p.dport} mai vista durante l'apprendimento"],
                              reason="Porta non comune verso un indirizzo pubblico nuovo.")
            if len(self.known_destinations) < 20000:
                self.known_destinations.add((p.dst, p.dport))
        if src_local and dst_internal and p.dport in ADMIN_PORTS and p.src not in self.gateways:
            self.lateral[p.src][(p.dst, p.dport)] = p.ts
        if p.dport in self.rules["ssh_ports"] or (p.dst, p.dport) in self.ssh_endpoints:
            self._ssh_attempt(p.ts, p.src, p.dst, p.dport, p.sport)

    def _payload(self, p, flow, from_client):
        data = p.payload[:600]
        if data.startswith(b"SSH-"):
            endpoint = (flow.server, flow.sport)
            if endpoint not in self.ssh_endpoints and len(self.ssh_endpoints) < 4096:
                self.ssh_endpoints.add(endpoint)
                if flow.sport not in self.rules["ssh_ports"]:
                    self.emit("ssh.nonstandard", flow.client, flow.server, dport=flow.sport, proto="TCP", certainty="certa",
                              evidence=[f"Banner: servizio SSH sulla porta {flow.sport}"],
                              reason="La porta risponde con il protocollo SSH.")
                    self._ssh_attempt(flow.start, flow.client, flow.server, flow.sport, flow.cport)
        if not from_client:
            return
        for mark in NSE_MARKS:
            if mark in data:
                self.emit("scan.nse", flow.client, flow.server, sport=flow.cport, dport=flow.sport, proto="TCP",
                          certainty="certa", ports=[flow.sport], evidence=[f"Firma: '{mark.decode()}' nella richiesta"],
                          reason="Stringa tipica degli script Nmap.")
                return
        strong = next((m for m in STRONG_VERSION_MARKS if m in data), None)
        if strong or (flow.payloads == 1 and data in WEAK_VERSION_PROBES):
            marks = self.version_marks[(flow.client, flow.server)]
            marks[strong or data] = p.ts
            recent = [m for m, t in marks.items() if p.ts - t < 300]
            if strong or len(recent) >= 3:
                self.emit("scan.version", flow.client, flow.server, dport=flow.sport, proto="TCP",
                          certainty="certa" if strong else "probabile", ports=[flow.sport],
                          evidence=[f"Sonde: {len(recent)} richieste di identificazione servizio"],
                          reason="Sequenza di richieste usata da nmap -sV.")

    def _os_signature(self, p, flags):
        """Sonde caratteristiche di nmap -O."""
        mark = None
        if flags == SYN and p.flags & ECE and p.flags & CWR and p.window == 3:
            mark = "ECN"
        elif flags == (SYN | FIN | URG | PSH):
            mark = "T3 (SYN+FIN+PSH+URG)"
        elif flags == 0 and p.window == 128 and p.options:
            mark = "T2 (NULL con opzioni)"
        elif flags == (FIN | PSH | URG) and p.window == 65535 and p.options:
            mark = "T7"
        elif flags == ACK and p.window in (1024, 32768) and 3 in p.options and 8 in p.options:
            mark = f"T4/T6 (ACK win {p.window})"
        elif flags == SYN and p.window in (1, 63, 4, 16, 512, 31337) and 3 in p.options:
            mark = f"SEQ win {p.window}"
        if mark:
            self._os_mark(p, mark)

    def _os_mark(self, p, mark):
        marks = self.os_marks[(p.src, p.dst)]
        marks[mark] = p.ts
        recent = [m for m, t in marks.items() if p.ts - t < 120]
        if len(recent) >= 3:
            self.emit("scan.os", p.src, p.dst, proto=p.proto, packets_count=len(recent),
                      certainty="certa" if len(recent) >= 5 else "probabile",
                      evidence=[f"Sonde OS: {', '.join(sorted(recent)[:8])}"],
                      reason="Combinazione di pacchetti anomali usata per riconoscere il sistema operativo.")

    # ================================================================ UDP / ICMP / SCTP / altri

    def _udp(self, p):
        if p.dport == 53 or p.sport == 53 or p.dport == 5353:
            self._dns(p)
        if len(p.payload) == 300 and p.payload == b"C" * 300:
            self._os_mark(p, "U1 (UDP 300 x 'C')")
            self._os_mark(p, "U1-porta-chiusa")
            self._os_mark(p, "U1-risposta-ICMP")
        if address_kind(p.dst) in ("multicast",) or p.dst.endswith(".255"):
            return
        key, reverse = (p.src, p.sport, p.dst, p.dport), (p.dst, p.dport, p.src, p.sport)
        if reverse in self.flows:
            flow = self.flows[reverse]
            flow.last, flow.synack = p.ts, True
            flow.in_bytes += len(p.payload)
            self._transfer(p.dst, p.src, 0, len(p.payload))
            return
        if p.src not in self.local_ips and self._own_port(p):
            return          # risposte a ricerche in rete (TV, telefoni) e traffico video (QUIC)
        if key not in self.flows:
            if len(self.flows) >= MAX_FLOWS:
                self.flows.clear()
            flow = self.flows[key] = Flow(p)
            if p.sport not in SERVICE_PORTS:
                self._add_probe(p, "udp", flow=flow)
        self.flows[key].last = p.ts
        self.flows[key].out_bytes += len(p.payload)
        self._transfer(p.src, p.dst, len(p.payload), 0)
        if p.src not in self.local_ips and not self.flows[key].synack:
            self._count_rate("udp", p)      # solo traffico a cui nessuno risponde

    def _dns(self, p):
        parsed = packets.dns_parse(p.payload)
        if not parsed:
            return
        response, rcode, questions = parsed
        if response:
            if rcode == 3 and p.sport == 53:
                queue = self.nxdomain[p.dst]
                queue.append(p.ts)
                recent = sum(1 for t in queue if p.ts - t < 60)
                if recent >= self.rules["nxdomain_per_minute"]:
                    self.emit("dns.nxdomain", p.dst, p.src, dport=53, proto="UDP", packets_count=recent, certainty="possibile",
                              evidence=[f"NXDOMAIN: {recent} risposte 'dominio inesistente' in un minuto"],
                              reason="Molti nomi inesistenti sono tipici di malware con domini generati.")
            return
        for name, _qtype in questions:
            labels = name.split(".")
            if len(labels) < 3 or labels[-1] in ("arpa", "local", "lan"):
                continue
            domain = ".".join(labels[-2:])
            sub = ".".join(labels[:-2])
            if len(self.dns_names) > 3000:
                self.dns_names.clear()
            names = self.dns_names[(p.src, domain)]
            if len(names) < 600:
                names[sub] = p.ts
            recent = [s for s, t in names.items() if p.ts - t < 300]
            if len(recent) < self.rules["dns_unique_subdomains"]:
                continue
            length = sum(map(len, recent)) / len(recent)
            randomness = entropy("".join(recent[-50:]).replace(".", ""))
            if length >= 24 and randomness >= 3.6:
                self.emit("dns.tunnel", p.src, p.dst, dport=53, proto="UDP", packets_count=len(recent), certainty="probabile",
                          evidence=[f"Dominio: {domain}", f"Sottodomini: {len(recent)} diversi in 5 minuti",
                                    f"Lunghezza media: {length:.0f} caratteri", f"Entropia: {randomness:.2f} bit/carattere"],
                          reason="Molti sottodomini lunghi e casuali possono trasportare dati dentro il DNS.")

    def _icmp(self, p):
        v4 = p.proto == "ICMP"
        echo = 8 if v4 else 128
        if p.quoted and p.quoted[0] == 17 and p.icmp_code in (3, 4):
            flow = None
            for key, candidate in self.flows.items():
                if key[0] == p.dst and key[2] == p.src and key[3] == p.quoted[1] and candidate.proto == "UDP":
                    flow = candidate
                    break
            if flow:
                flow.refused = True
        if p.icmp_type == echo:
            if p.icmp_code == 9:
                self._os_mark(p, "IE (echo code 9)")
                self._os_mark(p, "IE-tos")
                self._os_mark(p, "IE-df")
            self._add_probe(p, "echo", port=0)
            self._count_rate("icmp", p)
        elif v4 and p.icmp_type in (13, 17):
            self._add_probe(p, "icmp-ts", port=0)

    def _sctp(self, p):
        if p.icmp_type == 1:
            self._add_probe(p, "sctp_init")
        elif p.icmp_type == 10:
            self._add_probe(p, "sctp_cookie")

    def _other_protocol(self, p):
        if address_kind(p.dst) == "multicast":
            return
        seen = self.ip_protocols[(p.src, p.dst)]
        seen[p.proto] = p.ts
        recent = [n for n, t in seen.items() if p.ts - t < 120]
        if len(recent) >= 8:
            self.emit("scan.ipproto", p.src, p.dst, proto="IP", packets_count=len(recent), certainty="certa",
                      evidence=[f"Protocolli: {len(recent)} numeri di protocollo IP diversi"],
                      reason="Nessuna applicazione prova molti protocolli IP in sequenza (nmap -sO).")

    # ================================================================ ARP

    def _arp(self, p):
        if p.src == "0.0.0.0":
            return
        mac = p.arp_sha
        previous = self.arp_table.get(p.src)
        if previous and previous[0] != mac:
            gateway = p.src in self.gateways
            claims = sorted(ip for ip, (m, _) in self.arp_table.items() if m == mac and ip != p.src)
            evidence = [f"IP: {p.src}", f"MAC precedente: {previous[0]}", f"MAC nuovo: {mac}"]
            if claims:
                evidence.append(f"Altri IP dello stesso MAC: {', '.join(claims[:5])}")
            if gateway:
                self.emit("arp.spoof", p.src, p.dst, proto="ARP", evidence=evidence, certainty="probabile",
                          reason="Il MAC del gateway e' cambiato: schema tipico di un attacco man-in-the-middle.")
            else:
                self.emit("arp.change", p.src, p.dst, proto="ARP", evidence=evidence,
                          certainty="probabile" if claims else "possibile",
                          reason="Puo' essere un cambio di dispositivo, un conflitto di indirizzi o spoofing.")
        if len(self.arp_table) < 8192 or p.src in self.arp_table:
            self.arp_table[p.src] = (mac, p.ts)
        if p.arp_op == 1 and p.src != p.dst and p.src not in self.gateways and p.src not in self.local_ips:
            queue = self.arp_requests[p.src]
            queue.append((p.ts, p.dst))
            targets = {d for t, d in queue if p.ts - t < self.rules["short_window_s"]}
            if len(targets) >= self.rules["arp_hosts"]:
                self.emit("scan.arp", p.src, "", proto="ARP", packets_count=len(targets), certainty="probabile",
                          evidence=[f"Richieste ARP: {len(targets)} indirizzi diversi in un minuto"],
                          reason="Interrogazione sistematica della rete locale (nmap -sn / -PR o altri scanner).")

    # ================================================================ volumi

    def _count_rate(self, kind, p):
        entry = self.rate[(kind, p.dst)]
        entry[0] += 1
        if len(entry[1]) < 5000:
            entry[1].add(p.src)
        if len(entry[2]) < 64:
            entry[2].add(p.dport)

    def _transfer(self, local, remote, out_bytes, in_bytes):
        if address_kind(remote) != "public" or not is_internal(local):
            return
        entry = self.transfer[(local, remote)]
        if not entry[2] or self.now - entry[2] > 300:
            entry[0], entry[1], entry[2] = 0, 0, self.now
        entry[0] += out_bytes
        entry[1] += in_bytes
        if entry[0] > self.rules["exfil_bytes"] and entry[0] > 5 * max(1, entry[1]):
            self.emit("exfil", local, remote, proto="TCP/UDP", certainty="possibile",
                      evidence=[f"Invio: {entry[0] / 1e6:.0f} MB in 5 minuti", f"Ricezione: {entry[1] / 1e6:.1f} MB"],
                      reason="Grande volume in uscita con pochissime risposte. Puo' essere anche un backup.")

    # ================================================================ SSH

    def _ssh_attempt(self, ts, src, dst, port, sport):
        queue = self.ssh_tries[(src, dst, port)]
        queue.append(ts)
        recent = [t for t in queue if ts - t < 60]
        note = "Il contenuto e' cifrato: dalla rete non si vede se l'autenticazione e' fallita."
        if len(recent) >= self.rules["ssh_attempts"]:
            self.emit("ssh.attempts", src, dst, sport=sport, dport=port, proto="TCP", packets_count=len(recent),
                      certainty="probabile", ports=[port],
                      evidence=[f"Connessioni: {len(recent)} in un minuto verso la porta {port}", f"Nota: {note}"],
                      reason="Frequenza compatibile con un brute force.", bonus=min(12, len(recent) // 10))
            return
        long_window = [t for t in queue if ts - t < self.rules["long_window_s"]]
        if len(long_window) >= self.rules["ssh_attempts"] + 4:
            bursts = 1 + sum(1 for a, b in zip(long_window, long_window[1:]) if b - a > 60)
            if bursts >= 3:
                self.emit("ssh.intermittent", src, dst, dport=port, proto="TCP", packets_count=len(long_window),
                          certainty="possibile", ports=[port],
                          evidence=[f"Connessioni: {len(long_window)} in {bursts} raffiche nell'ultima ora", f"Nota: {note}"],
                          reason="Tentativi diradati per restare sotto le soglie.")

    def auth_event(self, ts, ok, user, source, server="localhost"):
        """Evento dal log di autenticazione del sistema (esito certo)."""
        self.now = max(self.now, ts)
        self.auth.append((ts, ok, user, source, server))
        window = [a for a in self.auth if ts - a[0] < 600]
        limit = self.rules["auth_failures"]
        mine = [a for a in window if a[3] == source and not a[1]]
        users = Counter(a[2] for a in mine)
        if ok:
            earlier = [a for a in self.auth if a[3] == source and not a[1] and ts - a[0] < 3600]
            if len(earlier) >= limit:
                self.emit("ssh.success_after_failures", source, server, dport=22, proto="TCP", certainty="certa",
                          evidence=[f"Log: accesso riuscito per '{user}'", f"Fallimenti precedenti: {len(earlier)} nell'ultima ora"],
                          reason="Un accesso riuscito dopo molti errori suggerisce una password indovinata.")
            return
        if len(users) >= limit and max(users.values()) <= 3:
            self.emit("ssh.spraying", source, server, dport=22, proto="TCP", packets_count=len(mine), certainty="certa",
                      evidence=[f"Utenti: {len(users)} diversi ({', '.join(list(users)[:6])})",
                                f"Fallimenti: {len(mine)} in 10 minuti"],
                      reason="Poche password provate su molti account.")
        elif len(mine) >= limit:
            self.emit("ssh.bruteforce", source, server, dport=22, proto="TCP", packets_count=len(mine), certainty="certa",
                      evidence=[f"Fallimenti: {len(mine)} in 10 minuti", f"Utente piu' colpito: {users.most_common(1)[0][0]}"],
                      reason="Il log di sistema registra autenticazioni fallite ripetute.", bonus=min(12, len(mine) // 10))
        sources = {a[3] for a in window if a[2] == user and not a[1]}
        if len(sources) >= 4:
            self.emit("ssh.distributed", "", server, dport=22, proto="TCP", packets_count=len(sources), certainty="certa",
                      evidence=[f"Sorgenti: {len(sources)} IP contro l'utente '{user}'"],
                      reason="Stesso account attaccato da piu' indirizzi.")

    # ================================================================ analisi periodica

    def tick(self, now):
        self.now = max(self.now, now)
        if self.first_ts is None:
            return
        self.learning = self.now - self.first_ts < self.rules["learning_minutes"] * 60
        if int(self.now) != self.second:
            self._flush_rates()
            self.second = int(self.now)
        if self.now - self.last_periodic >= 1.0:
            self.last_periodic = self.now
            self._scan_analysis()
        if self.now - self.window_start >= 10.0:
            self._close_window()
            self._slow_checks()
            self.window_start = self.now

    def _flush_rates(self):
        for (kind, dst), (count, sources, ports) in self.rate.items():
            if kind == "syn" and len(ports) > 20:
                continue        # molte porte: e' una scansione veloce, non un flood
            if count >= self.rules[f"{kind}_flood_pps"]:
                if kind == "udp":       # un picco di un secondo e' un video o un download, non un flood
                    seconds = [s for s in self.flood_seconds.get((kind, dst), []) if self.second - s < 5] + [self.second]
                    self.flood_seconds[(kind, dst)] = seconds
                    if len(seconds) < UDP_FLOOD_SECONDS:
                        continue
                many = len(sources) >= 10
                top = sorted(sources)[0] if len(sources) == 1 else ""
                self.emit(f"dos.{kind}", top, dst, proto=kind.upper(), packets_count=count, certainty="probabile",
                          evidence=[f"Frequenza: {count} pacchetti/s", f"Sorgenti: {len(sources)}"
                                    + (" (distribuito, DDoS)" if many else " (DoS)")],
                          reason="Volume molto superiore al normale verso un solo bersaglio.", bonus=10 if many else 0)
        self.rate.clear()

    def _scan_analysis(self):
        short = self.rules["short_window_s"]
        dirty, self.dirty_sources = self.dirty_sources, set()
        targets = set()
        for source in dirty:
            queue = self.probes.get(source)
            if not queue:
                continue
            recent = [p for p in queue if self.now - p.ts < short]
            targets.update(p.dst for p in recent)
            self._analyze_source(source, recent)
        for target in targets:
            self._analyze_target(target)

    def _analyze_source(self, source, recent):
        by_kind = defaultdict(list)
        for probe in recent:
            by_kind[probe.kind].append(probe)
        span = max(1.0, self.now - min((p.ts for p in recent), default=self.now))
        # Un evento si rinnova solo con prove nuove, non rileggendo le sonde gia' viste.
        since = self.analyzed.get(source, float("-inf"))
        if recent:
            self.analyzed[source] = recent[-1].ts

        for kind, probes in by_kind.items():
            if kind in ("echo", "icmp-ts"):
                continue
            stealth = kind in STEALTH
            if kind == "udp":
                # Contano solo le richieste senza risposta utile.
                probes = [p for p in probes if not (p.flow and p.flow.synack)]
            elif kind in ("ack", "fin", "maimon"):
                # Nmap riusa la stessa porta sorgente; le connessioni vere ne usano una ciascuna.
                sports = Counter(p.sport for p in probes)
                probes = [p for p in probes if sports[p.sport] >= 3]
            elif kind == "syn":
                probes = [p for p in probes if not (p.flow and p.flow.established and p.flow.payloads > 1)]
            need_ports = self.rules["stealth_ports"] if stealth else self.rules["vertical_ports"]
            need_hosts = self.rules["stealth_ports"] if stealth else self.rules["horizontal_hosts"]
            by_host, by_port = defaultdict(set), defaultdict(set)
            for p in probes:
                by_host[p.dst].add(p.port)
                by_port[p.port].add(p.dst)
            for dst, ports in by_host.items():
                chosen = [p for p in probes if p.dst == dst]
                if len(ports) >= need_ports and chosen[-1].ts > since:
                    self._report_scan(source, dst, kind, chosen, ports, "verticale", span)
            for port, hosts in by_port.items():
                chosen = [p for p in probes if p.port == port]
                if len(hosts) >= need_hosts and chosen[-1].ts > since:
                    if kind == "syn" and not any(p.nmap_syn for p in chosen):
                        answered = sum(1 for p in chosen if p.flow and p.flow.synack)
                        if answered > 0.4 * len(chosen):
                            continue    # navigazione normale: quasi tutti rispondono
                    self._report_scan(source, "", kind, chosen, {port}, f"orizzontale su {len(hosts)} host", span)

        echo = {p.dst for p in by_kind.get("echo", ())}
        stamps = {p.dst for p in by_kind.get("icmp-ts", ())}
        if not any(p.ts > since for p in recent):
            return
        if len(echo) >= self.rules["ping_hosts"]:
            self.emit("scan.ping", source, "", proto="ICMP", packets_count=len(echo), certainty="probabile",
                      evidence=[f"Echo request: {len(echo)} host diversi in un minuto"],
                      reason="Ping sweep della rete.")
        # nmap -sn privilegiato: echo, SYN 443, ACK 80 e timestamp verso lo stesso host.
        ack80 = {p.dst for p in by_kind.get("ack", ()) if p.port == 80}
        syn443 = {p.dst for p in by_kind.get("syn", ()) if p.port == 443 and p.nmap_syn}
        for dst in stamps | (ack80 & syn443):
            signals = [n for n, group in (("echo", echo), ("timestamp", stamps), ("SYN 443", syn443), ("ACK 80", ack80)) if dst in group]
            if len(signals) >= 2:
                self.emit("scan.discovery", source, dst, proto="ICMP/TCP", packets_count=len(signals),
                          certainty="certa" if len(signals) >= 3 else "probabile",
                          evidence=[f"Sonde: {', '.join(signals)}"],
                          reason="Combinazione di sonde tipica della host discovery di Nmap.")

    def _report_scan(self, source, dst, kind, probes, ports, shape, span):
        rate = len(probes) / span
        evidence = [f"Porte: {len(ports)} distinte (scansione {shape})",
                    f"Frequenza: {rate:.1f} sonde/s" + (" (alta frequenza)" if rate > 100 else "")]
        certainty = "certa"
        if kind == "syn":
            nmap_syn = sum(p.nmap_syn for p in probes) / len(probes)
            half = sum(1 for p in probes if p.flow and p.flow.half_open)
            full = sum(1 for p in probes if p.flow and p.flow.established)
            refused = sum(1 for p in probes if p.flow and p.flow.refused)
            evidence.append(f"Esiti: {half} half-open, {full} connessioni complete, {refused} rifiutate")
            if nmap_syn > 0.6 or half > full:
                code, reason = "scan.syn", "SYN senza completare l'handshake (nmap -sS)."
                certainty = "certa" if nmap_syn > 0.6 and len(ports) >= 15 else "probabile"
                if nmap_syn > 0.6:
                    evidence.append("Firma: finestra 1024-4096 con la sola opzione MSS, tipica di Nmap")
            elif full:
                code, reason, certainty = "scan.connect", "Handshake completati e subito chiusi (nmap -sT).", "probabile"
            else:
                code, certainty = "scan.tcp", "possibile"
                reason = "Nessuna porta aperta osservata: SYN e Connect scan non sono distinguibili."
        elif kind == "udp":
            code, certainty, reason = "scan.udp", "probabile", "Molte porte UDP interrogate senza conversazione (nmap -sU)."
            evidence.append(f"Risposte ICMP porta chiusa: {sum(1 for p in probes if p.flow and p.flow.refused)}")
        elif kind == "ack":
            code, certainty = "scan.ack", "probabile"
            reason = "ACK fuori da ogni connessione. ACK scan (-sA) e Window scan (-sW) sono identici sulla rete."
        else:
            code = f"scan.{kind}"
            reason = {"null": "Segmenti senza alcun flag (-sN).", "fin": "FIN verso porte senza connessione (-sF).",
                      "xmas": "Flag FIN+PSH+URG (-sX).", "maimon": "FIN+ACK senza connessione (-sM).",
                      "sctp_init": "Chunk SCTP INIT su molte porte (-sY).",
                      "sctp_cookie": "Chunk SCTP COOKIE-ECHO su molte porte (-sZ)."}[kind]
            if kind == "maimon":
                certainty = "probabile"
        proto = "UDP" if kind == "udp" else "SCTP" if kind.startswith("sctp") else "TCP"
        self.emit(code, source, dst, dport=min(ports) if len(ports) == 1 else 0, proto=proto, packets_count=len(probes),
                  evidence=evidence, reason=reason, certainty=certainty, ports=ports,
                  bonus=min(10, len(ports) // 100) + (6 if rate > 100 else 0))

    def _analyze_target(self, target):
        """Scansioni distribuite e decoy: piu' sorgenti contro lo stesso bersaglio."""
        sources = {}
        for source, queue in self.probes.items():
            ports = {p.port for p in queue
                     if p.dst == target and self.now - p.ts < 300 and p.kind not in ("echo", "icmp-ts")
                     and not (p.flow and p.flow.established)}
            if len(ports) >= 3:
                sources[source] = ports
        if len(sources) < 3:
            return
        union = set().union(*sources.values())
        identical = Counter(frozenset(v) for v in sources.values() if len(v) >= 10).most_common(1)
        if identical and identical[0][1] >= 3:
            members = sorted(s for s, v in sources.items() if frozenset(v) == identical[0][0])
            self.emit("scan.decoy", "", target, packets_count=len(members), certainty="possibile",
                      evidence=[f"Sorgenti: {', '.join(members[:8])}", f"Porte identiche per tutte: {len(identical[0][0])}"],
                      reason="Sorgenti diverse con le stesse sonde: alcune possono essere falsificate (nmap -D).")
        elif len(sources) >= 4 and len(union) >= 40:
            self.emit("scan.distributed", "", target, packets_count=len(union), certainty="possibile", ports=union,
                      evidence=[f"Sorgenti: {len(sources)} indirizzi", f"Porte complessive: {len(union)}"],
                      reason="Le porte sono suddivise fra piu' sorgenti.")

    def _slow_checks(self):
        window = self.rules["long_window_s"]
        for source, queue in self.probes.items():
            while queue and self.now - queue[0].ts > window:
                queue.popleft()
            probes = [p for p in queue if p.kind not in ("echo", "icmp-ts")
                      and not (p.flow and (p.flow.established or (p.kind == "udp" and p.flow.synack)))]
            if len(probes) < self.rules["vertical_ports"]:
                continue
            by_host = defaultdict(list)
            for p in probes:
                by_host[p.dst].append(p)
            for dst, items in by_host.items():
                ports = {p.port for p in items}
                duration = items[-1].ts - items[0].ts
                if len(ports) < self.rules["vertical_ports"] or duration < 180:
                    continue
                recent = {p.port for p in items if self.now - p.ts < self.rules["short_window_s"]}
                if len(recent) >= self.rules["vertical_ports"]:
                    continue            # gia' segnalata come scansione rapida
                bursts = 1 + sum(1 for a, b in zip(items, items[1:]) if b.ts - a.ts > 45)
                if not self._fresh(("slow", source, dst), items[-1].ts):
                    continue
                # Chi scandisce passa dalle porte dei servizi: se sono tutte alte e' solo un sospetto.
                certainty = "probabile" if any(port < 1024 for port in ports) else "possibile"
                self.emit("scan.slow", source, dst, proto="TCP/UDP", packets_count=len(items), certainty=certainty,
                          ports=ports,
                          evidence=[f"Porte: {len(ports)} in {duration / 60:.0f} minuti",
                                    f"Andamento: {'intermittente, ' + str(bursts) + ' raffiche' if bursts > 2 else 'lento e continuo'}"],
                          reason="Sonde diradate per evitare il rilevamento (-T0/-T1).")

        for (src, dst, port), times in self.beacons.items():
            if len(times) < self.rules["beacon_min_events"]:
                continue
            gaps = [b - a for a, b in zip(times, list(times)[1:])]
            mean = sum(gaps) / len(gaps)
            if not 10 <= mean <= 3600 or self.now - times[-1] > 2 * mean:
                continue
            jitter = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps)) / mean
            if jitter <= self.rules["beacon_max_jitter"] and self._fresh(("beacon", src, dst, port), times[-1]):
                self.emit("c2.beacon", src, dst, dport=port, proto="TCP", packets_count=len(times), certainty="possibile",
                          evidence=[f"Periodo: {mean:.1f} s", f"Variazione: {jitter * 100:.1f}%", f"Connessioni: {len(times)}"],
                          reason="Intervalli molto regolari: tipico dei malware, ma anche di aggiornamenti e telemetria.")

        for src, seen in self.lateral.items():
            recent = {d for (d, _), t in seen.items() if self.now - t < 300}
            if len(recent) >= self.rules["lateral_hosts"] and self._fresh(("lateral", src), max(seen.values())):
                ports = {p for (_, p), t in seen.items() if self.now - t < 300}
                self.emit("lateral", src, "", proto="TCP", packets_count=len(recent), certainty="possibile", ports=ports,
                          evidence=[f"Host amministrativi contattati: {len(recent)}", f"Porte: {', '.join(map(str, sorted(ports)))}"],
                          reason="Un host interno apre SMB/RDP/SSH/WinRM verso molte macchine.")

        for key in [k for k, f in self.flows.items() if self.now - f.last > (window if f.established else 120)]:
            del self.flows[key]
        for key in [k for k, f in self.fragments.items() if self.now - f["ts"] > 30]:
            del self.fragments[key]
        for key in [k for k, q in self.probes.items() if not q]:
            del self.probes[key]
            self.analyzed.pop(key, None)
        for key in [k for k, e in self.events.items() if self.now - e["last_seen"] > 7200]:
            del self.events[key]

    def _fresh(self, key, latest) -> bool:
        if latest <= self.reported.get(key, float("-inf")):
            return False
        if len(self.reported) > 8192:
            self.reported.clear()
        self.reported[key] = latest
        return True

    def _close_window(self):
        """Statistica e machine learning su finestre di 10 secondi."""
        seconds = max(1.0, self.now - self.window_start)
        total = {"pps": 0.0, "bps": 0.0, "conns": 0.0}
        rows = []
        for source, w in self.window.items():
            total["pps"] += w["packets"] / seconds
            total["bps"] += w["bytes"] / seconds
            total["conns"] += w["conns"]
            if w["packets"] >= 5:
                count = w["packets"]
                rows.append((source, [math.log1p(count), math.log1p(w["bytes"]), math.log1p(w["conns"]),
                                      math.log1p(len(w["dsts"])), math.log1p(len(w["ports"])), w["syn"] / count,
                                      w["udp"] / count, w["icmp"] / count, math.log1p(w["dns"])]))
        self.window.clear()

        alarmed = {e["src"] for e in self.events.values()
                   if e["risk"] >= 40 and not e["false_positive"] and self.now - e["last_seen"] < 600}
        floors = {"pps": 80.0, "bps": 250_000.0, "conns": 40.0}
        anomalous = False
        for metric, value in total.items():
            score = self.baseline[metric].zscore(value, floors[metric])
            if score > self.rules["zscore"] and not self.learning:
                anomalous = True
                top = max(rows, key=lambda r: r[1][2 if metric == "conns" else 1], default=("", None))[0]
                kind = "anomaly.connections" if metric == "conns" else "anomaly.volume"
                event = self.emit(kind, top, "", certainty="possibile",
                          evidence=[f"Metrica: {metric} = {value:.0f}", f"Normale: {self.baseline[metric].mean:.0f}",
                                    f"Scostamento: {score:.1f} deviazioni"],
                          reason="Valore molto lontano dal comportamento appreso. La causa puo' essere legittima (download, aggiornamenti).")
        # Il traffico sospetto non entra mai nella baseline: dopo un allarme si resta in
        # quarantena, e i valori gia' insoliti non vengono assimilati.
        if alarmed or (anomalous and not (event and event["false_positive"])):
            self.quarantine_until = self.now + 300
        if self.now >= self.quarantine_until:
            for metric, value in total.items():
                if self.baseline[metric].zscore(value, floors[metric]) <= self.rules["zscore"] / 2:
                    self.baseline[metric].update(value)

        if len(self.samples) >= 200 and self.now - self.forest_trained_at > 600:
            self.forest.fit(list(self.samples))
            self.forest_trained_at = self.now
        for source, row in rows:
            score = self.forest.score(row)
            if score >= self.rules["ml_threshold"] and not self.learning:
                if source not in alarmed and self._deviates(row):
                    self.emit("anomaly.ml", source, "", certainty="possibile",
                              evidence=[f"Punteggio Isolation Forest: {score:.2f}", f"Scostamenti: {self._deviates(row)}"],
                              reason="Comportamento raro rispetto a quello appreso, senza firme corrispondenti.")
            elif source not in alarmed and source not in self.local_ips | {""}:
                self.samples.append(row)
            elif source in self.local_ips and source not in alarmed:
                self.samples.append(row)

    def _deviates(self, row):
        if len(self.samples) < 200:
            return ""
        notes = []
        for i, name in enumerate(FEATURES):
            values = sorted(s[i] for s in self.samples)
            if row[i] > values[int(len(values) * 0.99)] * 1.25 + 0.5:
                notes.append(f"{name} oltre il 99° percentile")
        return ", ".join(notes[:4])

    # ================================================================ stato

    def export_baseline(self):
        return {"ewma": {k: [v.mean, v.var, v.count] for k, v in self.baseline.items()},
                "samples": list(self.samples)[-600:], "destinations": list(self.known_destinations)[:5000],
                "arp": {ip: mac for ip, (mac, _) in list(self.arp_table.items())[:2000]}}

    def import_baseline(self, data):
        for key, values in data.get("ewma", {}).items():
            if key in self.baseline:
                self.baseline[key] = Ewma(*values)
        self.samples.extend(data.get("samples", []))
        self.known_destinations.update((d, p) for d, p in data.get("destinations", []))
        for ip, mac in data.get("arp", {}).items():
            self.arp_table[ip] = (mac, 0.0)
