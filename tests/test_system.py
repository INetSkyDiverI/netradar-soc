"""Test di parser, archivio, API locale e analisi PCAP. Usa sempre una cartella dati temporanea."""

import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from builders import ATTACKER, ME, MSS, SYN, T0, ether, ipv4, tcp_segment

from netradar import authlog, catalog, hostscan, store, wifi
from netradar import geo, peripherals, remote
from netradar.__main__ import desktop_user
from netradar.app import App, attack_origins, lan_connections, map_scans
from netradar.capture import read_capture_file, write_pcap
from netradar.server import Server


class ParserTests(unittest.TestCase):
    def test_auth_lines(self):
        line = "2026-12-19T10:00:00+01:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 5000 ssh2"
        self.assertEqual(authlog.parse_line(line), (False, "admin", "203.0.113.5"))
        self.assertEqual(authlog.parse_line("Dec 19 10:00:00 h sshd-session[2]: Accepted publickey for bob from 10.0.0.2 port 1 ssh2: RSA SHA256:x"),
                         (True, "bob", "10.0.0.2"))
        self.assertIsNone(authlog.parse_line("Dec 19 10:00:00 h sudo: Failed password for x from 1.2.3.4 port 1"))
        forged = "Dec 19 10:00:00 h sshd[1]: Failed password for invalid user x from 9.9.9.9 port 1 from 203.0.113.5 port 2 ssh2"
        self.assertEqual(authlog.parse_line(forged)[2], "203.0.113.5")

    def test_wifi_security(self):
        def rsn(akm):
            body = b"\x01\x00" + b"\x00\x0f\xac\x04" + b"\x01\x00" + b"\x00\x0f\xac\x04" + b"\x01\x00" + b"\x00\x0f\xac" + bytes([akm])
            return bytes([48, len(body)]) + body

        self.assertEqual(wifi.security_from_ies(False, b""), "Aperta")
        self.assertEqual(wifi.security_from_ies(True, rsn(18)), "OWE")
        self.assertEqual(wifi.security_from_ies(True, rsn(2)), "WPA2")
        self.assertEqual(wifi.security_from_ies(True, rsn(8)), "WPA3")
        self.assertEqual(wifi.security_from_ies(True, b""), "WEP")
        self.assertEqual(wifi.channel_for(2437), (6, "2.4 GHz"))
        self.assertEqual(wifi.channel_for(5180), (36, "5 GHz"))
        self.assertEqual(wifi.channel_for(5955), (1, "6 GHz"))

    def test_linux_wifi_output(self):
        networks = wifi.parse_nmcli("AA\\:BB\\:CC\\:DD\\:EE\\:FF:Bar\\: gratis:2437 MHz:70:\n11\\:22\\:33\\:44\\:55\\:66:Casa:5180 MHz:40:WPA2 WPA3\n")
        self.assertEqual([(n["ssid"], n["security"]) for n in networks], [("Bar: gratis", "Aperta"), ("Casa", "WPA2/WPA3")])
        text = ("BSS aa:bb:cc:dd:ee:ff(on wlan0)\n\tfreq: 2412\n\tsignal: -50.00 dBm\n\tSSID: Libera\n\tcapability: ESS\n"
                "BSS 11:22:33:44:55:66(on wlan0)\n\tfreq: 5200\n\tsignal: -60.00 dBm\n\tSSID: Casa\n\tcapability: ESS Privacy\n\tRSN:\t * Version: 1\n"
                "\t\t * Authentication suites: PSK SAE\n")
        self.assertEqual([n["security"] for n in wifi.parse_iw(text)], ["Aperta", "WPA2/WPA3"])

    def test_scan_input(self):
        self.assertEqual(len(hostscan.expand_input("192.168.1.0/24")), 254)
        self.assertEqual(hostscan.expand_input("192.168.1.10-12"), ["192.168.1.10", "192.168.1.11", "192.168.1.12"])
        self.assertEqual(hostscan.expand_input("10.0.0.0/8 nonsense 300.1.1.1"), [])
        host = {"name": "DESKTOP-X", "vendor": "", "ports": [135, 445, 3389], "ttl": 128, "mac": "", "gateway": False,
                "self": False, "ip": "192.168.1.5"}
        self.assertEqual(hostscan.classify(host), "Windows")

    def test_device_fingerprint(self):
        base = {"name": "", "vendor": "", "ports": [], "ttl": 0, "mac": "", "gateway": False, "self": False, "ip": "192.168.1.9"}
        # Cast con la sola porta 8009 e MAC Google: prima restava Sconosciuto
        self.assertEqual(hostscan.classify({**base, "vendor": "Google", "ports": [8009], "ttl": 64}), "Web TV")
        # il Nest Hub annuncia servizi Cast ma e' un display smart, non una TV
        hub = {**base, "vendor": "Google", "ports": [8008, 8009], "model": "Google Nest Hub", "services": ["_googlecast._tcp"]}
        self.assertEqual(hostscan.classify(hub), "IoT")
        printer = {**base, "services": ["_ipp._tcp", "_pdl-datastream._tcp"]}
        self.assertEqual(hostscan.classify(printer), "Stampante")
        silent = {**base, "mac": "EC:BE:5F:8A:C5:80"}
        self.assertEqual(hostscan.classify(silent), "Sconosciuto")
        self.assertIn("OUI EC:BE:5F", silent["evidence"])
        # produttore dal registro IEEE: prima questi due restavano Sconosciuto
        self.assertIn("Vestel", hostscan.vendor_for("EC:BE:5F:8A:C5:80"))
        tv = {**base, "mac": "EC:BE:5F:8A:C5:80", "vendor": hostscan.vendor_for("EC:BE:5F:8A:C5:80")}
        self.assertEqual(hostscan.classify(tv), "Web TV")
        extender = {**base, "mac": "14:EA:63:49:C4:31", "vendor": hostscan.vendor_for("14:EA:63:49:C4:31")}
        self.assertEqual(hostscan.classify(extender), "Router")
        self.assertEqual(hostscan.vendor_for("56:68:13:CC:BF:3F"), "MAC privato (casuale)")
        self.assertTrue(hostscan.generic_name("Host-002.homenet.telecomitalia.it"))
        self.assertFalse(hostscan.generic_name("Salotto"))


class PeerTests(unittest.TestCase):
    def test_lan_connections(self):
        rows = [{"local": "192.168.1.10:445", "remote": "192.168.1.200:50111", "incoming": True},
                {"local": "192.168.1.10:52000", "remote": "192.168.1.200:22"},
                {"local": "192.168.1.10:52001", "remote": "93.184.216.34:443"},
                {"local": "127.0.0.1:5000", "remote": "127.0.0.1:51000"},
                {"local": "[::]:1", "remote": "garbage"}]
        self.assertEqual(lan_connections(rows, {"192.168.1.10"}),
                         [{"ip": "192.168.1.200", "incoming": [445], "outgoing": [22], "count": 2}])


class PeripheralTests(unittest.TestCase):
    def test_parse_windows(self):
        rows = [{"class": "Mouse", "name": "Mouse ottico", "id": "USB\\VID_1\\A", "maker": "X"},
                {"class": "USB", "name": "USB Root Hub (USB 3.0)", "id": "USB\\ROOT_HUB30\\1"},
                {"class": "Bluetooth", "name": "Cuffie", "id": "BTHENUM\\DEV_AA\\1", "connected": True},
                {"class": "Bluetooth", "name": "Telefono associato", "id": "BTHENUM\\DEV_BB\\1", "connected": False}]
        found = peripherals.parse_windows(json.dumps(rows))
        self.assertEqual([(d["group"], d["name"], d["bus"]) for d in found],
                         [("Bluetooth", "Cuffie", "Bluetooth"), ("Mouse e touchpad", "Mouse ottico", "USB")])
        self.assertEqual(peripherals.parse_windows(""), [])


class HomePositionTests(unittest.TestCase):
    def test_saved_clamped_and_cleared(self):
        with tempfile.TemporaryDirectory() as folder:
            app = App(folder, capture=False)
            try:
                self.assertEqual(app.update_settings({"home_pos": [14.2681, 99]})["home_pos"], [14.2681, 90.0])
                self.assertIsNone(app.update_settings({"home_pos": None})["home_pos"])
            finally:
                app.store.close()


class AlertSettingsTests(unittest.TestCase):
    def test_validated_and_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            app = App(folder, capture=False)
            try:
                alerts = app.update_settings({"alerts": {"level": "HIGH", "muted": ["anomaly", "x"]}})["alerts"]
                self.assertEqual(alerts, {"level": "HIGH", "pause_min": 0, "muted": ["anomaly"]})
                alerts = app.update_settings({"alerts": {"level": "boh", "pause_min": 99999}})["alerts"]
                self.assertEqual(alerts, {"level": "HIGH", "pause_min": 1440, "muted": ["anomaly"]})
            finally:
                app.store.close()


class ClearScreenTests(unittest.TestCase):
    def test_hides_finished_events_but_keeps_the_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            app = App(folder, capture=False)
            try:
                app.store._execute("INSERT INTO events(id, kind, category, severity, risk, src, first_seen, last_seen, false_positive, source) "
                                   "VALUES('a','scan.syn','nmap','HIGH',70,'203.0.113.5',?,?,0,'live')", (time.time() - 60, time.time() - 60))
                shown = lambda: (app.state(0)["summary"]["total"], len(app.state(0)["events"]))
                self.assertEqual(shown(), (1, 1))
                self.assertGreater(app.update_settings({"cleared_at": 1})["cleared_at"], time.time() - 5)
                self.assertEqual(shown(), (0, 0))
                self.assertEqual(len(app.store.events()), 1)             # l'archivio non si tocca
                app.update_settings({"cleared_at": 0})
                self.assertEqual(shown(), (1, 1))
            finally:
                app.store.close()


class AttackTrendTests(unittest.TestCase):
    def test_ten_series(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = store.Store(os.path.join(folder, "t.db"))
            try:
                rows = [("scan.syn", "MEDIUM", 10, 10, 0), ("scan.syn", "MEDIUM", 30, 95, 0), ("dos.syn", "HIGH", 95, 95, 0),
                        ("scan.syn", "INFORMATION", 50, 50, 0), ("ssh.spraying", "HIGH", 50, 50, 1), ("malformed", "LOW", 50, 50, 0)]
                for number, (kind, severity, first, last, false) in enumerate(rows):
                    archive._execute("INSERT INTO events(id, kind, severity, first_seen, last_seen, false_positive, source) "
                                     "VALUES(?,?,?,?,?,?,'live')", (str(number), kind, severity, first, last, false))
                trend = archive.attack_trend(0, 100, 4)
                found = {a["name"]: a for a in trend["attacks"]}
                self.assertEqual(len(found), 10)
                self.assertEqual(found["Scansione delle porte"]["series"], [1, 1, 1, 1])     # la seconda dura a lungo
                self.assertEqual(found["Scansione delle porte"]["count"], 2)
                self.assertEqual(found["Scansione delle porte"]["id"], "1")
                self.assertEqual(found["DoS e DDoS"]["series"], [0, 0, 0, 1])
                self.assertEqual(found["Password spraying"]["count"], 0)                     # falso positivo
                self.assertEqual(trend["other"], 1)
            finally:
                archive.close()

    def test_every_listed_kind_exists(self):
        kinds = [kind for _, _, group in catalog.TOP_ATTACKS for kind in group]
        self.assertEqual(len(kinds), len(set(kinds)))
        self.assertLessEqual(set(kinds), set(catalog.CATALOG))


class RemoteAccessTests(unittest.TestCase):
    def test_password_and_lockout(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertRaises(ValueError, remote.set_password, folder, "corta")
            remote.set_password(folder, "una-password-lunga")
            now = [0.0]
            login = remote.Login(folder, clock=lambda: now[0])
            self.assertEqual(login.check("a", "una-password-lunga"), "ok")
            self.assertEqual({login.check("b", "no") for _ in range(5)}, {"errata"})
            self.assertEqual(login.check("b", "una-password-lunga"), "bloccato")
            now[0] = 301
            self.assertEqual(login.check("b", "una-password-lunga"), "ok")

    def test_no_exposure_without_password_and_https(self):
        self.assertRaises(ValueError, Server, None, 0, "0.0.0.0")


class LaunchTests(unittest.TestCase):
    def test_browser_user_only_when_root_via_sudo(self):
        self.assertIsNone(desktop_user({"SUDO_UID": "1000"}, euid=1000))
        self.assertIsNone(desktop_user({}, euid=0))


class MapTests(unittest.TestCase):
    def test_country_lookup(self):
        self.assertEqual(geo.country("8.8.8.8"), "US")
        for ip in ("192.168.1.3", "127.0.0.1", "224.0.0.1", "non-un-ip", ""):
            self.assertEqual(geo.country(ip), "", ip)

    def test_map_scans(self):
        rows = [{"id": "a", "name": "SYN", "severity": "LOW", "category": "nmap", "src": "192.168.1.10", "dst": "8.8.8.8", "last_seen": 2},
                {"id": "b", "name": "SYN", "severity": "HIGH", "category": "nmap", "src": "192.168.1.3", "dst": "192.168.1.10", "last_seen": 5},
                {"id": "c", "name": "SSH", "severity": "HIGH", "category": "ssh", "src": "8.8.8.8", "dst": "", "last_seen": 9}]
        scans = map_scans(rows, {"192.168.1.10"}, locate=lambda ip: "US")
        self.assertEqual([(s["id"], s["from"], s["to"], s["own"]) for s in scans], [("c", "US", "", False), ("b", "", "", False), ("a", "", "US", True)])

    def test_attack_origins(self):  # "attack" distingue rosso e giallo
        def event(src, severity="HIGH", category="nmap", source="live"):
            return {"src": src, "severity": severity, "category": category, "source": source, "name": "TCP SYN Scan", "last_seen": 5}
        rows = [event("8.8.8.8", "LOW"), event("8.8.8.8", "CRITICAL"), event("192.168.1.3"), event("192.168.1.10"),
                event("8.8.4.4", source="pcap:x"), event("1.1.1.1", category="wifi")]
        result = attack_origins(rows, {"192.168.1.10"}, locate=lambda ip: "US")
        self.assertEqual(result["local"], 1)
        self.assertEqual([(c["code"], c["events"], c["severity"], len(c["ips"])) for c in result["countries"]], [("US", 2, "CRITICAL", 1)])


class StoreTests(unittest.TestCase):
    def test_wifi_dedup_retention_csv_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            db = store.Store(os.path.join(folder, "t.db"))
            network = wifi.make_network("aa:bb:cc:dd:ee:ff", "=HYPERLINK(1)", -40, 80, 2412, "Aperta")
            self.assertTrue(db.save_wifi(network))
            self.assertFalse(db.save_wifi(network))
            rows = db.wifi_networks()
            self.assertEqual((len(rows), rows[0]["sightings"]), (1, 2))
            self.assertIn("'=HYPERLINK(1)", store.to_csv(rows, ["ssid"]))
            version = db.save_rules(dict(catalog.DEFAULT_RULES, vertical_ports=30), "test")
            self.assertEqual(db.rules(version)["vertical_ports"], 30)
            with self.assertRaises(ValueError):
                catalog.validate_rules({"vertical_ports": -1})
            db.apply_retention(30)
            db.close()


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.app = App(cls.folder.name, capture=False)
        cls.server = Server(cls.app)
        cls.server.serve_in_background()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.app.stop()
        cls.folder.cleanup()

    def call(self, path, body=None, token=None, headers=None, raw=False):
        request = urllib.request.Request(self.base + path, data=body if isinstance(body, bytes) else
                                         None if body is None else json.dumps(body).encode(),
                                         headers={"X-Token": self.server.token if token is None else token, **(headers or {})})
        try:
            with self.opener.open(request, timeout=10) as response:
                data = response.read()
                return response.status, data if raw else json.loads(data)
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, None

    def test_security(self):
        self.assertEqual(self.call("/api/state", token="wrong")[0], 401)
        self.assertEqual(self.call("/api/shutdown", body={}, token="")[0], 401)
        self.assertEqual(self.call("/api/state", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.call("/../netradar.db")[0], 404)

    def test_static_files(self):
        for path in ("/", "/app.js", "/app.css", "/radar.js", "/audio.js", "/icon.svg", "/splash.png", "/sfx/click_001.ogg", "/icons.js", "/mapview.js", "/world.json"):
            status, data = self.call(path, raw=True)
            self.assertEqual(status, 200, path)
            self.assertGreater(len(data), 200, path)

    def test_pcap_events_notes_false_positive_export(self):
        records = [(ether(ipv4(ATTACKER, ME, 6, tcp_segment(40000, p, SYN, window=1024, options=MSS))), T0 + p * .01)
                   for p in range(20, 80)]
        path = os.path.join(self.folder.name, "scan.pcap")
        write_pcap(path, records, 1)
        self.assertEqual(len(list(read_capture_file(path))), 60)
        with open(path, "rb") as handle:
            status, result = self.call("/api/pcap", body=handle.read(), headers={"X-Filename": "scan.pcap"})
        self.assertEqual(status, 200)
        self.assertIn("TCP SYN Scan", result["names"])
        events = self.call("/api/events?search=SYN")[1]
        self.assertEqual(events[0]["source"], "pcap:scan.pcap")
        event_id = events[0]["id"]
        self.call("/api/event/note", {"id": event_id, "text": "verificato"})
        self.call("/api/event/false", {"id": event_id, "value": True})
        detail = self.call(f"/api/event?id={event_id}")[1]
        self.assertTrue(detail["false_positive"])
        self.assertEqual(detail["notes"][0]["text"], "verificato")
        self.assertTrue(detail["history"])
        self.assertIn(b"TCP SYN Scan", self.call(f"/api/export?what=event&format=csv&id={event_id}", raw=True)[1])
        self.assertIn(b"<html", self.call("/api/export?what=report&format=html", raw=True)[1])
        # Gli eventi da file non contano come eventi reali nel riepilogo.
        self.assertEqual(self.call("/api/state")[1]["summary"]["nmap"], 0)

    def test_state_settings_rules(self):
        status, state = self.call("/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(state["risk"]["score"], 0)
        self.assertEqual(self.call("/api/settings", {"audio": {"profile": "silent"}, "retention_days": 5})[1]["retention_days"], 5)
        first = self.call("/api/rules", {"rules": {"vertical_ports": 25}, "note": "a"})[1]
        self.call("/api/rules", {"rules": {"vertical_ports": 40}})
        restored = self.call("/api/rules/rollback", {"version": first["version"]})[1]
        self.assertEqual(restored["rules"]["vertical_ports"], 25)
        self.assertEqual(self.call("/api/rules", {"rules": {"zscore": -3}})[0], 400)
        saved = self.call("/api/settings", {"positions": {"192.168.1.5": [0.25, -7]}, "sweep": False})[1]
        self.assertEqual((saved["positions"], saved["sweep"]), ({"192.168.1.5": [0.25, -1.0]}, False))
        self.assertEqual(self.call("/api/settings", {"positions": {"a": "x"}})[0], 400)
        for path in ("/api/wifi", "/api/stats?range=900", "/api/rules"):
            self.assertEqual(self.call(path)[0], 200, path)


class PerformanceTests(unittest.TestCase):
    def test_throughput(self):
        from builders import new_engine, packets
        frames = [ether(ipv4(ATTACKER, ME, 6, tcp_segment(40000 + i % 500, 443, 0x18, payload=b"x" * 500))) for i in range(1000)]
        engine = new_engine()
        start = time.perf_counter()
        for i in range(50000):
            engine.process(packets.decode(frames[i % 1000], T0 + i / 20000, 1))
        rate = 50000 / (time.perf_counter() - start)
        print(f"\n    decodifica + analisi: {rate:,.0f} pacchetti/s", end=" ")
        self.assertGreater(rate, 8000)


if __name__ == "__main__":
    unittest.main()
