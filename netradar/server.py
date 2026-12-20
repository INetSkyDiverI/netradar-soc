"""Server dell'interfaccia. Di norma solo su 127.0.0.1; con password e HTTPS anche per altri dispositivi.
Ogni API richiede il token di sessione."""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

log = logging.getLogger("netradar")

LOGIN_PAGE = """<!doctype html><html lang="it"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetRADAR SOC - accesso</title><style>body{{display:grid;place-items:center;min-height:90vh;margin:0;background:#03070d;color:#e4f1f7;font:16px system-ui}}
form{{display:grid;gap:12px;width:min(320px,86vw)}}input,button{{font:inherit;padding:11px;border-radius:8px;border:1px solid #1b2f45;background:#0e1a29;color:inherit}}
button{{border-color:#2ee6a0;cursor:pointer}}p{{color:#f8626f;margin:0}}</style>
<form method="post" action="/login"><h1>NetRADAR SOC</h1><p>{message}</p>
<input type="password" name="password" placeholder="Password" autocomplete="current-password" required autofocus><button>Entra</button></form></html>"""

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
STATIC = {"/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
          "/app.js": ("app.js", "text/javascript"), "/radar.js": ("radar.js", "text/javascript"),
          "/audio.js": ("audio.js", "text/javascript"), "/icon.svg": ("icon.svg", "image/svg+xml"),
          "/splash.png": ("splash.png", "image/png"), "/icons.js": ("icons.js", "text/javascript"),
          "/mapview.js": ("mapview.js", "text/javascript"), "/world.json": ("world.json", "application/json")}
for _name in sorted(os.listdir(os.path.join(WEB, "sfx"))):
    if _name.endswith(".ogg"):
        STATIC[f"/sfx/{_name}"] = (f"sfx/{_name}", "audio/ogg")
MAX_JSON = 256 * 1024
MAX_PCAP = 100 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "NetRADAR"
    sys_version = ""
    timeout = 30

    def log_message(self, *args):
        pass

    @property
    def app(self):
        return self.server.app

    def _send(self, status, body: bytes, content_type="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data, status=200):
        self._send(status, json.dumps(data, ensure_ascii=False).encode())

    def _local_host(self) -> bool:
        """Difesa dal DNS rebinding: in locale si accetta solo il nome locale (da remoto protegge la password)."""
        if self.server.login:
            return True
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _authorized(self) -> bool:
        return hmac.compare_digest(self.headers.get("X-Token", "").encode(), self.server.token.encode())

    def do_GET(self):
        if not self._local_host():
            return self._json({"error": "host non ammesso"}, 403)
        url = urlsplit(self.path)
        if url.path == "/login" and self.server.login:
            return self._login_page()
        if url.path in STATIC:
            name, content_type = STATIC[url.path]
            with open(os.path.join(WEB, name), "rb") as handle:
                return self._send(200, handle.read(), content_type)
        if not self._authorized():
            return self._json({"error": "token mancante o errato"}, 401)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            self._api_get(url.path, query)
        except (ValueError, KeyError, TypeError) as exc:
            self._json({"error": f"richiesta non valida: {exc}"}, 400)
        except Exception:
            log.exception("errore API %s", url.path)
            self._json({"error": "errore interno"}, 500)

    def _api_get(self, path, query):
        app = self.app
        if path == "/api/state":
            self.server.last_seen = time.monotonic()
            self._json(app.state(int(query.get("since", 0))))
        elif path == "/api/ping":
            self._json({"ok": True})
        elif path == "/api/events":
            self._json(app.store.events(search=query.get("search", "")[:100], category=query.get("category", ""),
                                        severity=query.get("severity", ""), since=float(query.get("since", 0)),
                                        until=float(query.get("until", 0)), include_false=query.get("false", "1") == "1"))
        elif path == "/api/peripherals":
            self._json(app.peripherals())
        elif path == "/api/attackmap":
            self._json(app.attack_map(float(query.get("hours", 24))))
        elif path == "/api/event":
            event = app.store.event(query.get("id", ""))
            self._json(event or {"error": "evento non trovato"}, 200 if event else 404)
        elif path == "/api/wifi":
            self._json(app.store.wifi_networks())
        elif path == "/api/stats":
            self._json(app.store.stats(time.time() - min(7 * 86400, max(60, float(query.get("range", 3600))))))
        elif path == "/api/attacktrend":
            span = min(30 * 86400, max(600, int(float(query.get("range", 86400)))))
            buckets = {600: 30, 3600: 12, 86400: 24, 604800: 28}.get(span, 30)
            end = (time.time() // (span / buckets) + 1) * (span / buckets)
            self._json(app.store.attack_trend(end - span, end, buckets, app.settings["cleared_at"]))
        elif path == "/api/rules":
            self._json({"rules": app.engine.rules, "versions": app.store.rule_versions()})
        elif path == "/api/export":
            name, content_type, text = app.export(query.get("what", "events"), query.get("format", "csv"), query.get("id", ""))
            self._send(200, text.encode(), content_type, {"Content-Disposition": f'attachment; filename="{name}"', "X-Filename": name})
        else:
            self._json({"error": "non trovato"}, 404)

    def _login_page(self, message="", status=200):
        self._send(status, LOGIN_PAGE.format(message=message).encode(), "text/html")

    def _login(self):
        length = int(self.headers.get("Content-Length", 0))
        if not 0 < length <= 2048:
            return self._login_page("Richiesta non valida.", 400)
        password = parse_qs(self.rfile.read(length).decode("utf-8", "replace")).get("password", [""])[0]
        result = self.server.login.check(self.client_address[0], password)
        if result == "ok":
            log.info("accesso da %s", self.client_address[0])
            return self._send(303, b"", "text/plain", {"Location": f"/#{self.server.token}"})
        log.warning("accesso rifiutato (%s) da %s", result, self.client_address[0])
        self._login_page("Troppi tentativi: riprova tra 5 minuti." if result == "bloccato" else "Password errata.",
                         429 if result == "bloccato" else 401)

    def do_POST(self):
        if self.path == "/login" and self.server.login:
            return self._login()
        if not self._local_host() or not self._authorized():
            self.rfile.read(max(0, min(MAX_JSON, int(self.headers.get("Content-Length") or 0))))
            return self._json({"error": "non autorizzato"}, 401)
        path = urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length", 0))
            if path == "/api/pcap":
                return self._pcap(length)
            if not 0 <= length <= MAX_JSON:
                return self._json({"error": "richiesta troppo grande"}, 413)
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("serve un oggetto JSON")
            self._api_post(path, data)
        except (ValueError, KeyError, TypeError) as exc:
            self._json({"error": f"richiesta non valida: {exc}"}, 400)
        except Exception:
            log.exception("errore API %s", path)
            self._json({"error": "errore interno"}, 500)

    def _api_post(self, path, data):
        app = self.app
        if path == "/api/discovery":
            if data.get("action") == "stop":
                app.stop_discovery()
                return self._json({"ok": True})
            error = app.start_discovery(str(data.get("range", ""))[:500])
            self._json({"error": error} if error else {"ok": True})
        elif path == "/api/public-ip":
            self._json({"ip": app.detect_public_ip()})
        elif path == "/api/wifi/scan":
            app.wifi_request.set()
            self._json({"ok": True})
        elif path == "/api/wifi/captive":
            self._json(app.check_captive())
        elif path == "/api/event/note":
            text = str(data["text"]).strip()
            if not text:
                raise ValueError("nota vuota")
            app.store.add_note(str(data["id"]), text)
            self._json({"ok": True})
        elif path == "/api/event/false":
            self._json({"ok": app.false_positive(str(data["id"]), bool(data["value"]))})
        elif path == "/api/rules":
            self._json(app.set_rules(dict(data["rules"]), str(data.get("note", ""))))
        elif path == "/api/rules/rollback":
            self._json(app.rollback_rules(int(data["version"])))
        elif path == "/api/settings":
            self._json(app.update_settings(data))
        elif path == "/api/shutdown":
            self._json({"ok": True})
            self.server.shutdown_requested.set()
        else:
            self._json({"error": "non trovato"}, 404)

    def _pcap(self, length):
        if not 0 < length <= MAX_PCAP:
            return self._json({"error": "file vuoto o oltre 100 MB"}, 413)
        label = "".join(c for c in self.headers.get("X-Filename", "file") if c.isalnum() or c in "._- ")
        handle, path = tempfile.mkstemp(suffix=".pcap")
        try:
            with os.fdopen(handle, "wb") as out:
                remaining = length
                while remaining:
                    chunk = self.rfile.read(min(remaining, 1 << 20))
                    if not chunk:
                        raise ValueError("caricamento interrotto")
                    out.write(chunk)
                    remaining -= len(chunk)
            self._json(self.app.analyze_capture(path, label))
        finally:
            os.remove(path)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, app, port=0, address="127.0.0.1", login=None, tls=None):
        if address != "127.0.0.1" and not (login and tls):
            raise ValueError("fuori da 127.0.0.1 servono password e HTTPS")
        self.login, self.tls = login, tls
        super().__init__((address, port), Handler)
        self.app = app
        self.token = secrets.token_urlsafe(24)
        self.last_seen = 0.0
        self.shutdown_requested = threading.Event()
        app.server_port = self.server_address[1]

    def get_request(self):
        sock, address = super().get_request()
        if self.tls:                  # la negoziazione avviene nel thread della richiesta, non blocca gli altri
            sock.settimeout(30)
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, address

    def handle_error(self, request, client_address):
        log.info("connessione interrotta da %s", client_address[0])

    @property
    def url(self):
        return f"{'https' if self.tls else 'http'}://127.0.0.1:{self.server_address[1]}/#{self.token}"

    def serve_in_background(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
