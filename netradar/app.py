"""Orchestratore: sensori -> motore -> archivio -> interfaccia."""

from __future__ import annotations

import html
import ipaddress
import json
import logging
import os
import queue
import socket
import sys
import tempfile
import threading
import time
import urllib.request
from collections import deque

from . import peripherals
from . import geo
from . import __version__, catalog, hostscan, packets, sysinfo, wifi
from .authlog import AuthLog
from .capture import Capture, read_capture_file
from .engine import Engine
from .store import Store, to_csv

log = logging.getLogger("netradar")

DEFAULT_SETTINGS = {
    "retention_days": 30,
    "wifi_interval_s": 60,
    "audio": {"profile": "soc", "master": 0.7, "radar": 0.35, "alarm": 0.8, "ui": 0.4, "muted": False,
              "cooldown_s": 6, "disabled": []},
    "low_power": False,
    "sweep": True,
    "positions": {},
    # Solo finestre e suoni di avviso: il rilevamento e l'archivio non ne dipendono.
    "alerts": {"level": "HIGH", "pause_min": 0, "muted": []},
    "home": "IT",
    "home_pos": None,
    "home_acc": None,          # precisione in metri, se la posizione e' stata rilevata
    "cleared_at": 0.0,         # "Pulisci schermo": nasconde cio' che e' finito prima; l'archivio resta
}
EVENT_FIELDS = ["id", "name", "category", "severity", "risk", "certainty", "src", "dst", "sport", "dport", "proto",
                "first_seen", "last_seen", "count", "packets", "reason", "evidence", "mitigation", "false_positive", "source"]
HOST_FIELDS = ["ip", "mac", "name", "type", "vendor", "ports", "latency", "first_seen", "last_seen"]
WIFI_FIELDS = ["ssid", "bssid", "security", "rssi", "quality", "frequency", "channel", "band", "first_seen", "last_seen",
               "sightings", "captive"]


def default_data_dir() -> str:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        return os.path.join(base, "NetRadarSOC")
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/NetRadarSOC")
    return os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "netradar-soc")


def system_info() -> dict:
    """Sistema di questo computer: decide quali comandi suggerire in "Cosa fare"."""
    family = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    distro = ""
    if family == "linux":
        try:
            with open("/etc/os-release", encoding="utf-8") as handle:
                distro = next((line[3:].strip().strip('"') for line in handle if line.startswith("ID=")), "")
        except OSError:
            pass
    return {"family": family, "distro": distro}


def lan_connections(connections: list, local_ips: set) -> list:
    """Altri host della rete con connessioni TCP aperte verso/da questo computer."""
    peers: dict = {}
    for item in connections:
        try:
            local_port = int(item["local"].rsplit(":", 1)[1])
            remote, remote_port = item["remote"].rsplit(":", 1)
            remote = remote.strip("[]").split("%")[0].removeprefix("::ffff:")
            address = ipaddress.ip_address(remote)
        except (ValueError, IndexError, KeyError):
            continue
        if not address.is_private or address.is_loopback or address.is_unspecified or remote in local_ips:
            continue
        peer = peers.setdefault(remote, {"ip": remote, "incoming": set(), "outgoing": set(), "count": 0})
        peer["count"] += 1
        if item.get("incoming"):
            peer["incoming"].add(local_port)
        else:
            peer["outgoing"].add(int(remote_port))
    return [dict(p, incoming=sorted(p["incoming"]), outgoing=sorted(p["outgoing"])) for _, p in sorted(peers.items())]


def attack_origins(events: list, local_ips: set, locate=geo.country) -> dict:
    """Raggruppa per paese le sorgenti Internet degli attacchi realmente rilevati dal vivo."""
    order = list(catalog.SEVERITIES)
    countries: dict = {}
    local = unknown = 0
    for event in events:
        src = event.get("src", "")
        if event.get("source", "live") != "live" or event.get("category") not in ("nmap", "ssh", "dos", "anomaly") or not src or src in local_ips:
            continue
        if geo.public(src) is None:
            local += 1
            continue
        code = locate(src)
        if not code:
            unknown += 1
            continue
        country = countries.setdefault(code, {"code": code, "events": 0, "severity": order[0], "attack": False, "ips": {}})
        country["attack"] |= event["category"] != "nmap"        # rosso: attacco; giallo: sola scansione
        ip = country["ips"].setdefault(src, {"ip": src, "events": 0, "severity": order[0], "names": set(), "last_seen": 0})
        for item in (country, ip):
            item["events"] += 1
            if order.index(event["severity"]) > order.index(item["severity"]):
                item["severity"] = event["severity"]
        ip["names"].add(event["name"])
        ip["last_seen"] = max(ip["last_seen"], event["last_seen"])
    for country in countries.values():
        country["ips"] = sorted((dict(ip, names=sorted(ip["names"])) for ip in country["ips"].values()), key=lambda i: -i["last_seen"])
    return {"countries": sorted(countries.values(), key=lambda c: -c["events"]), "local": local, "unknown": unknown}


def map_scans(events: list, local_ips: set, locate=geo.country, limit=20) -> list:
    """Scansioni e attacchi dal vivo, anche locali: "" come paese significa rete locale (sulla mappa: il punto TU)."""
    def place(ip):
        return "" if not ip or ip in local_ips or geo.public(ip) is None else locate(ip)
    scans = [e for e in events if e.get("category") in ("nmap", "ssh", "dos") and e.get("source", "live") == "live"]
    scans.sort(key=lambda e: -e["last_seen"])
    return [{"id": e["id"], "name": e["name"], "category": e["category"], "severity": e["severity"], "src": e.get("src", ""), "dst": e.get("dst", ""),
             "from": place(e.get("src", "")), "to": place(e.get("dst", "")), "own": e.get("src", "") in local_ips,
             "last_seen": e["last_seen"]} for e in scans[:limit]]


class App:
    def __init__(self, data_dir: str, *, capture=True, interface="", authlog_path=""):
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        self.data_dir = data_dir
        self.store = Store(os.path.join(data_dir, "netradar.db"))
        self.settings = self._merge(DEFAULT_SETTINGS, self.store.get("settings", {}))
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.capture_enabled, self.interface = capture, interface
        self.server_port = 0

        self.adapters: list = []
        self.engine = Engine(self.store.rules(), on_event=self._on_event)
        self.engine.suppressed = self.store.suppressions()
        baseline = self.store.get("baseline")
        if baseline:
            try:
                self.engine.import_baseline(baseline)
            except (TypeError, ValueError, KeyError):
                log.warning("baseline salvata non leggibile, si riparte da zero")

        self.capture = Capture()
        self.authlog = AuthLog(self._on_auth, authlog_path)
        self.cpu = sysinfo.CpuMeter()

        self.dirty: dict = {}
        self.notifications: deque = deque(maxlen=300)
        self.sequence = 0
        self.stats = {"pps": 0.0, "bytes_in": 0.0, "bytes_out": 0.0, "connections": 0, "cpu": 0.0, "memory": 0.0, "drops": 0}
        self.connections: list = []
        self.peripherals_lock = threading.Lock()
        self.peripherals_cache: dict = {}
        self.peripherals_at = float("-inf")

        self.hosts: dict = {}
        self.discovery = {"running": False, "done": 0, "total": 0, "pass": 0, "range": "", "status": "Ferma."}
        self.discovery_stop = threading.Event()
        self.discovery_thread: threading.Thread | None = None

        self.wifi_state = {"networks": [], "error": "", "scanning": False, "last": 0.0}
        self.wifi_request = threading.Event()
        self.public_ip = ""
        self.pcap_status = ""
        self._threads: list = []

    @staticmethod
    def _merge(default, saved):
        result = dict(default)
        for key, value in (saved or {}).items():
            if key in result and isinstance(value, type(result[key])) or key in result and isinstance(result[key], (int, float)):
                result[key] = {**result[key], **value} if isinstance(value, dict) else value
        return result

    # ================================================================ avvio

    def start(self):
        self.store.apply_retention(int(self.settings["retention_days"]))
        for target in (self._network_info, self._consume, self._housekeeping, self._wifi_loop):
            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            self._threads.append(thread)
        self.authlog.start()

    def stop(self):
        self.stop_event.set()
        self.discovery_stop.set()
        self.wifi_request.set()
        self.capture.stop()
        self.authlog.stop()
        for thread in self._threads:
            thread.join(5.0)
        with self.lock:
            self._flush_events()
            self.store.put("baseline", self.engine.export_baseline())
        self.store.close()

    def _network_info(self):
        adapters = hostscan.local_adapters()
        addresses = {a["ip"] for a in adapters} | {"127.0.0.1", "::1"}
        try:
            addresses |= {info[4][0].split("%")[0] for info in socket.getaddrinfo(socket.gethostname(), None)}
        except OSError:
            pass
        with self.lock:
            self.adapters = adapters
            self.engine.local_ips = addresses
            self.engine.local_macs = {a["mac"].upper() for a in adapters if a["mac"]}
            self.engine.gateways = {a["gateway"] for a in adapters if a["gateway"]}
        # La cattura parte dopo aver conosciuto gli indirizzi locali.
        if self.capture_enabled and not self.stop_event.is_set():
            self.capture.start(self.interface)

    # ================================================================ flussi

    def _consume(self):
        while not self.stop_event.is_set():
            try:
                item = self.capture.queue.get(timeout=0.5)
            except queue.Empty:
                with self.lock:
                    self.engine.tick(time.time())
                continue
            batch = [item]
            while len(batch) < 500:
                try:
                    batch.append(self.capture.queue.get_nowait())
                except queue.Empty:
                    break
            with self.lock:
                for data, ts, linktype in batch:
                    try:
                        packet = packets.decode(data, ts, linktype)
                        if packet and not self._own_traffic(packet):
                            self.engine.process(packet)
                    except Exception:  # un pacchetto ostile non deve fermare il sensore
                        log.exception("errore analizzando un pacchetto")

    def _own_traffic(self, packet) -> bool:
        return packet.proto == "TCP" and self.server_port in (packet.sport, packet.dport) \
            and packet.src in ("127.0.0.1", "::1")

    def _on_event(self, event, is_new, raised):
        self.dirty[event["id"]] = event
        if (is_new or raised) and not event["false_positive"]:
            self.notify("event", id=event["id"], kind=event["kind"], category=event["category"], name=event["name"],
                        severity=event["severity"], src=event["src"], dst=event["dst"], new=is_new)

    def _on_auth(self, ts, ok, user, source):
        with self.lock:
            self.engine.auth_event(ts, ok, user, source)

    def notify(self, kind_of, **data):
        self.sequence += 1
        self.notifications.append(dict(data, seq=self.sequence, type=kind_of, ts=time.time()))

    def _flush_events(self):
        if self.dirty:
            events, self.dirty = list(self.dirty.values()), {}
            self.store.save_events(events)

    def _housekeeping(self):
        last_packets, last_in, last_out, last = 0, 0, 0, time.monotonic()
        tick = 0
        recent: list = []
        while not self.stop_event.wait(1.0):
            tick += 1
            try:
                now = time.monotonic()
                span, last = max(0.1, now - last), now
                if tick % 5 == 1:
                    self.connections = sysinfo.connections()
                with self.lock:
                    engine = self.engine
                    self.stats = {
                        "pps": round((engine.total_packets - last_packets) / span, 1),
                        "bytes_in": round((engine.bytes_in - last_in) / span),
                        "bytes_out": round((engine.bytes_out - last_out) / span),
                        "connections": len(self.connections), "cpu": self.cpu.read(),
                        "memory": round(sysinfo.memory_mb(), 1), "drops": self.capture.drops,
                    }
                    last_packets, last_in, last_out = engine.total_packets, engine.bytes_in, engine.bytes_out
                    self._flush_events()
                    baseline = engine.export_baseline() if tick % 60 == 0 else None
                if baseline:
                    self.store.put("baseline", baseline)
                recent.append(self.stats)
                if tick % 10 == 0:
                    average = {k: sum(r[k] for r in recent) / len(recent) for k in ("pps", "bytes_in", "bytes_out", "cpu")}
                    recent = []
                    summary = self.store.summary(time.time() - 3600)
                    self.store.save_stats(dict(self.stats, **average, ts=time.time(), events=summary["total"], risk=self.risk()["score"]))
                if tick % 3600 == 0:
                    self.store.apply_retention(int(self.settings["retention_days"]))
            except Exception:
                log.exception("errore nella manutenzione periodica")

    def risk(self) -> dict:
        """Rischio complessivo: l'evento piu' grave, attenuato col tempo, piu' un contributo degli altri."""
        now = time.time()
        with self.lock:
            values = sorted((e["risk"] * max(0.0, 1 - (now - e["last_seen"]) / 900) for e in self.engine.events.values()
                             if not e["false_positive"] and e["last_seen"] > self.settings["cleared_at"]), reverse=True)
        score = 0
        if values:
            score = min(100, int(values[0] + min(12, sum(v > 20 for v in values[1:]) * 3)))
        return {"score": score, "level": catalog.severity_for(score)}

    # ================================================================ discovery

    def start_discovery(self, text: str) -> str:
        if self.discovery["running"] or (self.discovery_thread and self.discovery_thread.is_alive()):
            return "Scansione gia' in corso o in arresto."
        addresses = hostscan.expand_input(text)
        if not addresses:
            return "Input non valido. Usa 192.168.1.0/24, 192.168.1.10-30 oppure un IP."
        self.discovery_stop.clear()
        self.hosts = {}
        self.discovery.update(running=True, done=0, total=len(addresses), range=text, status="Avvio scansione...")
        self.discovery["pass"] = 0
        self.discovery_thread = threading.Thread(target=self._discover, args=(addresses,), daemon=True)
        self.discovery_thread.start()
        return ""

    def stop_discovery(self):
        self.discovery_stop.set()
        self.discovery.update(running=False, status="Scansione fermata.")

    def _discover(self, addresses):
        try:
            while not self.discovery_stop.is_set() and not self.stop_event.is_set():
                self.discovery["pass"] += 1
                with self.lock:
                    self.engine.own_scan_until = time.time() + 3600
                hostscan.scan(addresses, self._on_host, self._on_progress, self.discovery_stop, self.adapters or None)
                with self.lock:
                    self.engine.own_scan_until = time.time() + 5
                self.discovery_stop.wait(20)
        except Exception:
            log.exception("errore nella scoperta dispositivi")
            self.discovery["status"] = "Errore nella scansione (vedi log)."
        finally:
            with self.lock:
                self.engine.own_scan_until = time.time() + 5
            self.discovery["running"] = False

    def _on_progress(self, done, total):
        if not self.discovery_stop.is_set():
            self.discovery.update(done=done, total=total,
                                  status=f"Giro {self.discovery['pass']}: {done}/{total} indirizzi, {len(self.hosts)} dispositivi.")

    def _on_host(self, ip, host):
        if self.discovery_stop.is_set():
            return
        with self.lock:
            if host is None:
                known = self.hosts.get(ip)
                if known:
                    known["missed"] += 1
                    if known["missed"] >= 3:
                        del self.hosts[ip]
                return
            is_new = ip not in self.hosts
            host["missed"], host["seen"] = 0, time.time()
            previous = self.hosts.get(ip)
            if previous:
                host["name"] = host["name"] or previous["name"]
                if host["confidence"] < previous["confidence"]:
                    host.update({k: previous[k] for k in ("type", "confidence", "evidence")})
            self.hosts[ip] = host
            if is_new:
                self.notify("host", ip=ip, name=host["name"] or host["type"])
        self.store.save_host(host)

    def detect_public_ip(self) -> str:
        """Unica richiesta verso Internet, solo quando l'utente sceglie 'Pubblico'."""
        if not self.public_ip:
            try:
                with urllib.request.urlopen("https://api.ipify.org/?format=text", timeout=4) as response:
                    found = hostscan.expand_input(response.read(64).decode("ascii", "replace").strip())
                    self.public_ip = found[0] if len(found) == 1 else ""
            except OSError:
                return ""
        return self.public_ip

    # ================================================================ Wi-Fi

    def _wifi_loop(self):
        while not self.stop_event.is_set():
            interval = float(self.settings["wifi_interval_s"])
            # La prima scansione parte subito; poi si segue l'intervallo scelto.
            pause = 2.0 if not self.wifi_state["last"] else max(15.0, interval) if interval else 3600.0
            manual = self.wifi_request.wait(pause)
            if self.stop_event.is_set():
                return
            if not manual and not interval and self.wifi_state["last"]:
                continue
            self.wifi_request.clear()
            try:
                self.scan_wifi()
            except Exception:
                log.exception("errore nella scansione Wi-Fi")
                self.wifi_state.update(scanning=False, error="Errore nella scansione Wi-Fi (vedi log).")

    def scan_wifi(self):
        self.wifi_state["scanning"] = True
        networks, error = wifi.scan()
        now = time.time()
        for network in networks:
            if self.store.save_wifi(network) and network["security"] == "Aperta":
                self._open_network(network)
        with self.lock:
            self.wifi_state.update(networks=sorted(networks, key=lambda n: -n["rssi"]), error=error, scanning=False, last=now)

    def _open_network(self, network):
        with self.lock:
            self.engine.now = max(self.engine.now, time.time())
            self.engine.emit("wifi.open", network["bssid"], "", proto="802.11", certainty="certa",
                             evidence=[f"SSID: {network['ssid']}", f"BSSID: {network['bssid']}",
                                       f"Segnale: {network['rssi']} dBm, canale {network['channel']} ({network['band']})"],
                             reason="La rete annuncia accesso senza password e senza cifratura.")
            self.notify("wifi_open", ssid=network["ssid"])

    def check_captive(self) -> dict:
        ssid = wifi.current_ssid()
        if not ssid:
            return {"ssid": "", "result": "Non sei collegato ad alcuna rete Wi-Fi: verifica non possibile."}
        result = wifi.check_captive_portal()
        self.store.set_captive(ssid, result)
        return {"ssid": ssid, "result": f"Captive portal: {result}"}

    # ================================================================ PCAP

    def analyze_capture(self, path: str, label: str) -> dict:
        """Analisi offline: gli eventi sono marcati con la loro origine e non suonano."""
        found: dict = {}
        engine = Engine(self.store.rules(), on_event=lambda e, *_: found.__setitem__(e["id"], e))
        engine.rules["learning_minutes"] = 0
        count, last = 0, 0.0
        for data, ts, linktype in read_capture_file(path):
            packet = packets.decode(data, ts, linktype)
            if packet:
                engine.process(packet)
                count, last = count + 1, ts
        if count:
            engine.tick(last + 1.1)
            engine.tick(last + 11)
        self.store.save_events(list(found.values()), source=f"pcap:{label[:80]}")
        return {"packets": count, "events": len(found), "names": sorted({e["name"] for e in found.values()})}

    # ================================================================ dati per l'interfaccia

    def peripherals(self) -> dict:
        """Periferiche di questo computer; l'elenco costa qualche secondo, quindi si conserva per 15 s."""
        with self.peripherals_lock:
            if time.monotonic() - self.peripherals_at > 15:
                self.peripherals_cache = peripherals.devices()
                self.peripherals_at = time.monotonic()
            return self.peripherals_cache

    def attack_map(self, hours: float) -> dict:
        since = max(time.time() - max(1.0, min(24 * 30, hours)) * 3600, self.settings["cleared_at"])
        events = self.store.events(since=since, include_false=False, limit=5000)
        with self.lock:
            local_ips = set(self.engine.local_ips)
        return dict(attack_origins(events, local_ips), scans=map_scans(events, local_ips), now=time.time(), home=self.settings["home"], home_pos=self.settings["home_pos"],
                    home_acc=self.settings["home_acc"])

    def state(self, since: int) -> dict:
        cleared = self.settings["cleared_at"]
        summary = self.store.summary(max(time.time() - 86400, cleared))
        recent = self.store.events(since=max(time.time() - 3600, cleared), include_false=False, limit=200)
        with self.lock:
            wifi_networks = self.wifi_state["networks"]
            engine = self.engine
            sensors = [s.as_dict() for s in self.capture.sensors]
            if not sensors:
                sensors = [{"name": "Cattura pacchetti", "state": "errore" if self.capture.error else "fermo",
                            "error": self.capture.error or ("disattivata" if not self.capture_enabled else ""),
                            "received": 0, "drops": 0}]
            sensors.append({"name": "Log autenticazione SSH", "state": self.authlog.state, "error": self.authlog.detail,
                            "received": self.authlog.lines, "drops": 0})
            sensors.append({"name": "Wi-Fi", "state": "errore" if self.wifi_state["error"] else "attivo",
                            "error": self.wifi_state["error"], "received": len(wifi_networks), "drops": 0})
            elapsed = (engine.now - engine.first_ts) if engine.first_ts else 0
            return {
                "version": __version__, "now": time.time(), "seq": self.sequence,
                "notifications": [n for n in self.notifications if n["seq"] > since],
                "stats": dict(self.stats, total_packets=engine.total_packets),
                "summary": summary, "risk": self.risk(), "sensors": sensors,
                "events": [e for e in recent if e["source"] == "live"],
                "peers": lan_connections(self.connections, engine.local_ips),
                "hosts": sorted(self.hosts.values(), key=lambda h: tuple(map(int, h["ip"].split(".")))),
                "discovery": dict(self.discovery, busy=bool(self.discovery_thread and self.discovery_thread.is_alive())),
                "network": {"adapters": self.adapters, "public_ip": self.public_ip},
                "system": system_info(),
                "learning": {"active": engine.learning, "elapsed_min": round(elapsed / 60, 1),
                             "target_min": engine.rules["learning_minutes"], "samples": len(engine.samples),
                             "ml_ready": bool(engine.forest.forest)},
                "wifi": {"total": len(wifi_networks), "open": sum(n["security"] == "Aperta" for n in wifi_networks),
                         "networks": wifi_networks, "scanning": self.wifi_state["scanning"], "error": self.wifi_state["error"],
                         "last": self.wifi_state["last"]},
                "settings": self.settings, "pcap_status": self.pcap_status,
            }

    def update_settings(self, changes: dict) -> dict:
        audio = {**self.settings["audio"], **(changes.get("audio") or {})}
        merged = dict(self.settings)
        if "alerts" in changes:
            wanted = {**self.settings["alerts"], **(changes["alerts"] or {})}
            level = wanted["level"] if wanted["level"] in ("MEDIUM", "HIGH", "CRITICAL", "NONE") else "HIGH"
            merged["alerts"] = {"level": level, "pause_min": max(0, min(1440, int(wanted["pause_min"]))),
                                "muted": [c for c in ("nmap", "ssh", "dos", "anomaly", "wifi") if c in wanted["muted"]]}
        if "home" in changes:
            code = str(changes["home"]).upper()
            if len(code) == 2 and code.isascii() and code.isalpha():
                merged["home"] = code
        if "cleared_at" in changes:       # l'ora la decide il motore; 0 = mostra di nuovo tutto
            merged["cleared_at"] = time.time() if changes["cleared_at"] else 0.0
        if "home_pos" in changes:
            # Posizione scelta o rilevata [longitudine, latitudine]; None = centro del paese.
            point = changes["home_pos"]
            merged["home_pos"] = None if not point else [round(max(-180.0, min(180.0, float(point[0]))), 5),
                                                         round(max(-90.0, min(90.0, float(point[1]))), 5)]
            accuracy = changes.get("home_acc")
            merged["home_acc"] = max(1, round(float(accuracy))) if point and accuracy else None
        if "retention_days" in changes:
            merged["retention_days"] = max(1, min(3650, int(changes["retention_days"])))
        if "wifi_interval_s" in changes:
            merged["wifi_interval_s"] = max(0, min(3600, int(changes["wifi_interval_s"])))
        if "low_power" in changes:
            merged["low_power"] = bool(changes["low_power"])
        if "sweep" in changes:
            merged["sweep"] = bool(changes["sweep"])
        if "positions" in changes:
            # Posizioni dei sistemi sul radar, in unita' di raggio.
            merged["positions"] = {str(k)[:64]: [max(-1.0, min(1.0, float(v[0]))), max(-1.0, min(1.0, float(v[1])))]
                                   for k, v in list(dict(changes["positions"]).items())[:2048]}
        merged["audio"] = {k: audio[k] for k in DEFAULT_SETTINGS["audio"]}
        self.settings = merged
        self.store.put("settings", merged)
        if "wifi_interval_s" in changes:
            self.wifi_request.set()
        return merged

    def set_rules(self, candidate: dict, note: str) -> dict:
        rules = catalog.validate_rules({**self.engine.rules, **candidate})
        if not self.store.rule_versions():
            self.store.save_rules(dict(catalog.DEFAULT_RULES), "Valori predefiniti")
        version = self.store.save_rules(rules, note or "Modifica manuale")
        with self.lock:
            self.engine.rules = rules
        return {"version": version, "rules": rules}

    def rollback_rules(self, version: int) -> dict:
        return self.set_rules(self.store.rules(version), f"Ripristino della versione {version}")

    def false_positive(self, event_id: str, value: bool) -> bool:
        key = self.store.mark_false_positive(event_id, value)
        if not key:
            return False
        with self.lock:
            (self.engine.suppressed.add if value else self.engine.suppressed.discard)(key)
            if key in self.engine.events:
                self.engine.events[key]["false_positive"] = value
        return True

    # ================================================================ esportazione

    def export(self, what: str, form: str, event_id: str = ""):
        """Ritorna (nome_file, tipo, testo)."""
        stamp = time.strftime("%Y%m%d_%H%M%S")
        if what == "event":
            event = self.store.event(event_id)
            rows, columns = ([event] if event else []), EVENT_FIELDS
        elif what == "hosts":
            rows, columns = self.store.hosts(), HOST_FIELDS
        elif what == "wifi":
            rows, columns = self.store.wifi_networks(5000), WIFI_FIELDS
        elif what == "report":
            return f"NetRADAR_report_{stamp}.html", "text/html", self.html_report()
        else:
            what, rows, columns = "events", self.store.events(limit=5000), EVENT_FIELDS
        if form == "json":
            return f"NetRADAR_{what}_{stamp}.json", "application/json", json.dumps(rows, indent=2, ensure_ascii=False)
        return f"NetRADAR_{what}_{stamp}.csv", "text/csv", "\ufeff" + to_csv(rows, columns)

    def html_report(self) -> str:
        def table(headers, rows):
            head = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
            body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in row) + "</tr>" for row in rows)
            return f"<table><tr>{head}</tr>{body}</table>"

        def when(ts):
            return time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(ts))

        hosts = self.store.hosts()
        events = self.store.events(since=time.time() - 86400, include_false=False, limit=500)
        return ("<!DOCTYPE html><html lang='it'><head><meta charset='utf-8'><title>NetRADAR Report</title><style>"
                "body{background:#04090e;color:#e6f4f1;font-family:Segoe UI,sans-serif;padding:32px}h1{color:#2ee6a0}"
                "table{width:100%;border-collapse:collapse;margin-bottom:32px}td,th{padding:8px;border-bottom:1px solid #1c3a47;"
                "text-align:left;font-size:13px}th{color:#38bdf8}</style></head><body>"
                f"<h1>NetRADAR SOC {__version__}</h1><p>Report del {when(time.time())}</p><h2>Dispositivi ({len(hosts)})</h2>"
                + table(["IP", "Nome", "Tipo", "Produttore", "MAC", "Porte", "Ultimo contatto"],
                        [[h["ip"], h["name"], h["type"], h["vendor"], h["mac"], " ".join(map(str, h["ports"])), when(h["last_seen"])] for h in hosts])
                + f"<h2>Eventi delle ultime 24 ore ({len(events)})</h2>"
                + table(["Ora", "Gravita'", "Rischio", "Minaccia", "Sorgente", "Destinazione", "Origine"],
                        [[when(e["last_seen"]), e["severity"], e["risk"], e["name"], e["src"], e["dst"], e["source"]] for e in events])
                + "</body></html>")
