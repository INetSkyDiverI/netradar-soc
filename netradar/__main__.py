"""Avvio di NetRADAR SOC."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import shutil
import subprocess
import sys
import time
import urllib.request
import webbrowser
from logging.handlers import RotatingFileHandler

from netradar import __version__, remote
from netradar.app import App, default_data_dir
from netradar.server import Server


def say(text):
    if sys.stdout:          # nell'eseguibile senza console stdout non esiste
        print(text, flush=True)


def find_browser():
    if sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
            for relative in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
                path = os.path.join(base or "", relative)
                if base and os.path.exists(path):
                    return path
        return ""
    if sys.platform == "darwin":
        for base in ("/Applications", os.path.expanduser("~/Applications")):
            for name in ("Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser"):
                path = f"{base}/{name}.app/Contents/MacOS/{name}"
                if os.path.exists(path):
                    return path
        return ""
    return shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome") or ""


def desktop_user(environ=os.environ, euid=None):
    """Con sudo o pkexec, l'utente che ha lanciato il programma: il browser va aperto a nome suo."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return None
    try:
        import pwd
        entry = pwd.getpwuid(int(environ.get("SUDO_UID") or environ.get("PKEXEC_UID") or 0))
    except (ImportError, ValueError, KeyError):
        return None
    return entry if entry.pw_uid else None


def as_user(user):
    """Argomenti di Popen per eseguire un programma grafico come l'utente del desktop, senza privilegi."""
    runtime = f"/run/user/{user.pw_uid}"
    env = {"HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name, "PATH": "/usr/local/bin:/usr/bin:/bin",
           "DISPLAY": os.environ.get("DISPLAY") or ":0",
           "XAUTHORITY": os.environ.get("XAUTHORITY") or os.path.join(user.pw_dir, ".Xauthority"),
           "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}
    for key in ("LANG", "WAYLAND_DISPLAY"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    return {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": os.getgrouplist(user.pw_name, user.pw_gid)[:16 if sys.platform == "darwin" else None],
            "env": env, "cwd": user.pw_dir}


def open_window(url, data_dir):
    """Finestra senza barre del browser; ritorna il processo se possiamo seguirne la chiusura."""
    browser, user, extra = find_browser(), desktop_user(), {}
    profile = os.path.join(data_dir, "browser")
    if user:
        extra = as_user(user)
        profile = os.path.join(user.pw_dir, ".cache", "netradar-soc-window")   # deve poterci scrivere l'utente
        if not browser and shutil.which("firefox-esr"):
            return subprocess.Popen([shutil.which("firefox-esr"), url], **extra)
    elif hasattr(os, "geteuid") and os.geteuid() == 0:
        say("Avviato da root senza sudo: apri l'indirizzo qui sotto con il browser del tuo utente.")
        return None
    if browser:
        errors = open(os.path.join(data_dir, "browser.log"), "ab")
        return subprocess.Popen([browser, f"--app={url}", f"--user-data-dir={profile}",
                                 "--autoplay-policy=no-user-gesture-required", "--no-first-run",
                                 "--no-default-browser-check", "--start-maximized", "--disable-background-mode",
                                 "--disable-background-timer-throttling", "--disable-renderer-backgrounding"],
                                stdout=subprocess.DEVNULL, stderr=errors, **extra)
    webbrowser.open(url)
    return None


def running_instance(path):
    try:
        with open(path, encoding="utf-8") as handle:
            info = json.load(handle)
        request = urllib.request.Request(f"http://127.0.0.1:{int(info['port'])}/api/ping", headers={"X-Token": info["token"]})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=2):
            return f"http://127.0.0.1:{int(info['port'])}/#{info['token']}"
    except (OSError, ValueError, KeyError):
        return ""


def serve_remote(args, data_dir):
    """Servizio senza finestra, raggiungibile dalla rete."""
    try:
        login = remote.Login(data_dir)
    except (OSError, ValueError, KeyError):
        say(f"Prima imposta la password: netradar-soc --set-password --data {data_dir}")
        return 1
    app = App(data_dir, capture=not args.no_capture, interface=args.interface, authlog_path=args.authlog)
    server = Server(app, args.port or 8443, args.listen, login, remote.tls_context(data_dir))
    server.serve_in_background()
    app.start()
    say(f"NetRADAR SOC {__version__} in ascolto su https://{args.listen}:{server.server_address[1]}/login")
    try:
        while not server.shutdown_requested.wait(1.0):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        app.stop()
    return 0


def main():
    parser = argparse.ArgumentParser(prog="netradar-soc", description="Monitoraggio difensivo di rete in tempo reale.")
    parser.add_argument("--no-browser", action="store_true", help="non aprire la finestra; stampa l'indirizzo")
    parser.add_argument("--no-capture", action="store_true", help="non catturare pacchetti")
    parser.add_argument("--interface", default="", help="cattura solo su questa interfaccia")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--data", default="", help="cartella dei dati")
    parser.add_argument("--authlog", default="", help="file di log SSH da seguire")
    parser.add_argument("--pcap", default="", help="analizza un file pcap/pcapng ed esce")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--listen", default="127.0.0.1", help="0.0.0.0 = raggiungibile da altri dispositivi (password e HTTPS)")
    parser.add_argument("--set-password", action="store_true", help="imposta la password per l'accesso da altri dispositivi")
    args = parser.parse_args()

    data_dir = args.data or default_data_dir()
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    handler = RotatingFileHandler(os.path.join(data_dir, "netradar.log"), maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    logging.basicConfig(handlers=[handler], level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.set_password:
        password = getpass.getpass("Nuova password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        try:
            remote.set_password(data_dir, password)
        except ValueError as exc:
            say(f"Errore: {exc}")
            return 1
        say("Password salvata.")
        return 0

    if args.listen != "127.0.0.1":
        return serve_remote(args, data_dir)

    if args.pcap:
        app = App(data_dir, capture=False)
        say(json.dumps(app.analyze_capture(args.pcap, os.path.basename(args.pcap)), indent=2, ensure_ascii=False))
        app.store.close()
        return 0

    instance = os.path.join(data_dir, "instance.json")
    existing = running_instance(instance)
    if existing:
        say(f"Gia' in esecuzione: {existing}")
        if not args.no_browser:
            open_window(existing, data_dir)
        return 0

    app = App(data_dir, capture=not args.no_capture, interface=args.interface, authlog_path=args.authlog)
    server = Server(app, args.port)
    server.serve_in_background()
    app.start()
    descriptor = os.open(instance, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"port": server.server_address[1], "token": server.token, "pid": os.getpid()}, handle)

    window = None
    if args.no_browser:
        say(f"NetRADAR SOC {__version__} attivo. Apri: {server.url}")
    else:
        window = open_window(server.url, data_dir)
        # Sempre stampato: se la finestra non compare, l'indirizzo resta a portata di mano.
        say(f"NetRADAR SOC {__version__} attivo. Se la finestra non si apre: {server.url}")
    previous, quiet = 0.0, 0
    try:
        while not server.shutdown_requested.wait(1.0):
            # Si contano i giri senza richieste, cosi' la sospensione del PC non chiude il programma.
            quiet = quiet + 1 if server.last_seen == previous else 0
            previous = server.last_seen
            # Finestra chiusa: la pagina non chiede piu' dati (subito se il browser e' anche uscito).
            if window and server.last_seen and (quiet > 180 or quiet > 8 and window.poll() is not None):
                break
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        app.stop()
        try:
            os.remove(instance)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
