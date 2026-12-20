"""Crea le distribuzioni.

  python build.py deb   -> dist/netradar-soc_<versione>_all.deb   (Debian 12 e Ubuntu)
  python build.py arch  -> dist/netradar-soc-<versione>-1-any.pkg.tar.xz   (Arch Linux)
  python build.py slackware -> dist/netradar-soc-<versione>-noarch-1.txz
  python build.py macos -> dist/NetRADAR-SOC-<versione>-macos.zip   (app per macOS, serve Python 3.9+)
  python build.py exe   -> dist/NetRADAR-SOC/NetRADAR-SOC.exe     (Windows, serve PyInstaller)
  python build.py setup -> dist/NetRADAR-SOC-Setup-<versione>.exe (dopo "exe", serve Inno Setup 6)
"""

import io
import os
import subprocess
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

from netradar import __version__  # noqa: E402

DIST = os.path.join(HERE, "dist")

# -I impedisce di importare moduli dalla cartella corrente: il programma gira anche come root.
LAUNCHER = """#!/bin/sh
exec python3 -I -c 'import sys; sys.path.insert(0, "/usr/lib/netradar-soc"); from netradar.__main__ import main; sys.exit(main())' "$@"
"""

DESKTOP = """[Desktop Entry]
Type=Application
Name=NetRADAR SOC
Comment=Monitoraggio difensivo della rete
Exec=netradar-soc
Icon=netradar-soc
Terminal=false
Categories=Network;Security;Monitor;
"""

SERVICE = """[Unit]
Description=NetRADAR SOC in rete (HTTPS con password, porta 8443)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/netradar-soc --listen 0.0.0.0 --port 8443 --data /var/lib/netradar-soc
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""

# Modalita' sentinella (router in DMZ): la cattura vede i pacchetti prima del firewall, che poi scarta
# tutto cio' che arriva da Internet. Resta raggiungibile solo la pagina con password (8443).
# Priorita' -150 in prerouting: dopo conntrack e prima del DNAT, quindi copre anche le porte di Docker.
NFT_RULES = """table inet netradar_sentinella
delete table inet netradar_sentinella
table inet netradar_sentinella {
  chain ingresso {
    type filter hook prerouting priority -150; policy accept;
    tcp dport 8443 accept
    meta nfproto ipv4 ct state new fib daddr type local ip saddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } counter drop
  }
}
"""

SENTINEL_SERVICE = """[Unit]
Description=NetRADAR sentinella: scarta le connessioni in arrivo da Internet
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /usr/lib/netradar-soc/sentinella.nft
ExecStop=/usr/sbin/nft delete table inet netradar_sentinella

[Install]
WantedBy=multi-user.target
"""

SENTINEL = """#!/bin/sh
case "$1" in
  on)  systemctl enable --now netradar-soc-sentinella && echo "Sentinella attiva: ora puoi mettere questo server in DMZ." ;;
  off) systemctl disable --now netradar-soc-sentinella && echo "Sentinella spenta: PRIMA togli la DMZ dal router." ;;
  *)   nft list table inet netradar_sentinella 2>/dev/null || echo "Sentinella non attiva. Uso: sudo netradar-soc-sentinella on|off" ;;
esac
"""

CONTROL = """Package: netradar-soc
Version: {version}
Section: net
Priority: optional
Architecture: all
Depends: python3 (>= 3.9), openssl, nftables
Recommends: iproute2, iputils-ping, iw | network-manager, chromium | firefox-esr
Suggests: nmap
Installed-Size: {size}
Maintainer: NetRADAR <netradar@localhost>
Description: Monitoraggio difensivo della rete in tempo reale
 Radar dei dispositivi, rilevamento di scansioni Nmap, brute force SSH e
 anomalie, inventario passivo delle reti Wi-Fi, con interfaccia web locale.
 Per catturare i pacchetti va avviato con i privilegi di rete (sudo).
"""


def files():
    """(percorso nel pacchetto, contenuto, permessi)"""
    base = os.path.join(HERE, "netradar")
    for folder, directories, names in os.walk(base):
        directories[:] = sorted(d for d in directories if d != "__pycache__")
        for name in sorted(names):
            path = os.path.join(folder, name)
            relative = os.path.relpath(path, HERE).replace(os.sep, "/")
            with open(path, "rb") as handle:
                data = handle.read()
            if not name.endswith((".png", ".gz", ".ogg")):
                data = data.replace(b"\r\n", b"\n")
            yield f"usr/lib/netradar-soc/{relative}", data, 0o644
    yield "usr/bin/netradar-soc", LAUNCHER.encode(), 0o755
    yield "lib/systemd/system/netradar-soc-web.service", SERVICE.encode(), 0o644
    yield "usr/lib/netradar-soc/sentinella.nft", NFT_RULES.encode(), 0o644
    yield "lib/systemd/system/netradar-soc-sentinella.service", SENTINEL_SERVICE.encode(), 0o644
    yield "usr/sbin/netradar-soc-sentinella", SENTINEL.encode(), 0o755
    yield "usr/share/applications/netradar-soc.desktop", DESKTOP.encode(), 0o644
    with open(os.path.join(base, "web", "icon.svg"), "rb") as handle:
        yield "usr/share/icons/hicolor/scalable/apps/netradar-soc.svg", handle.read(), 0o644
    with open(os.path.join(HERE, "README.md"), "rb") as handle:
        yield "usr/share/doc/netradar-soc/README.md", handle.read().replace(b"\r\n", b"\n"), 0o644


def tarball(entries, compression="gz"):
    buffer = io.BytesIO()
    folders = set()
    with tarfile.open(fileobj=buffer, mode=f"w:{compression}", format=tarfile.GNU_FORMAT) as archive:
        def add(name, data=None, mode=0o755):
            info = tarfile.TarInfo(name)
            info.mtime, info.mode, info.uname, info.gname = int(time.time()), mode, "root", "root"
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

        add("./")
        for path, data, mode in entries:
            parts = path.split("/")[:-1]
            for depth in range(1, len(parts) + 1):
                folder = "./" + "/".join(parts[:depth]) + "/"
                if folder not in folders:
                    folders.add(folder)
                    add(folder)
            add("./" + path, data, mode)
    return buffer.getvalue()


def ar_member(name, data):
    header = f"{name:<16}{int(time.time()):<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
    return header + data + (b"\n" if len(data) % 2 else b"")


def build_deb():
    content = list(files())
    size = sum(len(data) for _, data, _ in content) // 1024 + 1
    control = CONTROL.format(version=__version__, size=size).encode()
    os.makedirs(DIST, exist_ok=True)
    target = os.path.join(DIST, f"netradar-soc_{__version__}_all.deb")
    with open(target, "wb") as handle:
        handle.write(b"!<arch>\n" + ar_member("debian-binary", b"2.0\n")
                     + ar_member("control.tar.gz", tarball([("control", control, 0o644)]))
                     + ar_member("data.tar.gz", tarball(content)))
    print(target)


# Slackware non ha systemd: script in rc.d (spento finche' non lo si rende eseguibile).
SLACK_RC = """#!/bin/sh
# NetRADAR SOC in rete (HTTPS con password, porta 8443)
PID=/var/run/netradar-soc.pid
start() {
  [ -f $PID ] && kill -0 $(cat $PID) 2>/dev/null && { echo "gia' avviato"; return; }
  /usr/bin/netradar-soc --listen 0.0.0.0 --port 8443 --data /var/lib/netradar-soc >>/var/log/netradar-soc.log 2>&1 &
  echo $! >$PID
}
stop() {
  [ -f $PID ] && kill $(cat $PID) 2>/dev/null
  rm -f $PID
}
case "$1" in
  start) start ;;
  stop) stop ;;
  restart) stop; sleep 2; start ;;
  *) echo "Uso: $0 start|stop|restart" ;;
esac
"""

SLACK_SENTINEL = """#!/bin/sh
case "$1" in
  on)  /usr/sbin/nft -f /usr/lib/netradar-soc/sentinella.nft && echo "Sentinella attiva (fino al riavvio)." ;;
  off) /usr/sbin/nft delete table inet netradar_sentinella && echo "Sentinella spenta: PRIMA togli la DMZ dal router." ;;
  *)   nft list table inet netradar_sentinella 2>/dev/null || echo "Sentinella non attiva. Uso: netradar-soc-sentinella on|off" ;;
esac
"""


def build_arch():
    content = []
    for path, data, mode in files():
        # su Arch /lib e /usr/sbin sono collegamenti: un pacchetto non puo' contenerli
        if path.startswith("lib/"):
            path = "usr/" + path
        content.append((path.replace("usr/sbin/", "usr/bin/"), data, mode))
    info = {"pkgname": "netradar-soc", "pkgbase": "netradar-soc", "pkgver": f"{__version__}-1",
            "pkgdesc": "Monitoraggio difensivo della rete in tempo reale", "url": "https://localhost/netradar",
            "builddate": int(time.time()), "packager": "NetRADAR <netradar@localhost>",
            "size": sum(len(data) for _, data, _ in content), "arch": "any", "license": "custom"}
    lines = [f"{key} = {value}" for key, value in info.items()]
    lines += [f"depend = {name}" for name in ("python", "openssl", "nftables")]
    lines += [f"optdepend = {name}" for name in ("iproute2", "iputils", "iw", "networkmanager", "chromium", "nmap")]
    os.makedirs(DIST, exist_ok=True)
    target = os.path.join(DIST, f"netradar-soc-{__version__}-1-any.pkg.tar.xz")
    with open(target, "wb") as handle:
        handle.write(tarball([(".PKGINFO", ("\n".join(lines) + "\n").encode(), 0o644)] + content, "xz"))
    print(target)


def build_slackware():
    content = []
    for path, data, mode in files():
        if path.startswith("lib/systemd/"):
            continue
        if path == "usr/sbin/netradar-soc-sentinella":
            data = SLACK_SENTINEL.encode()
        content.append((path, data, mode))
    text = ["NetRADAR SOC (monitoraggio difensivo della rete)", "", "Radar dei dispositivi, rilevamento di scansioni Nmap, attacchi SSH,",
            "DoS e anomalie, con interfaccia web locale.", "", "Richiede python3 (3.9 o successivo), openssl e nftables.",
            "In rete: chmod +x /etc/rc.d/rc.netradar-soc", "", "", "", ""]
    description = "".join(f"netradar-soc:{' ' + line if line else ''}\n" for line in text)
    content += [("etc/rc.d/rc.netradar-soc", SLACK_RC.encode(), 0o644), ("install/slack-desc", description.encode(), 0o644)]
    os.makedirs(DIST, exist_ok=True)
    target = os.path.join(DIST, f"netradar-soc-{__version__}-noarch-1.txz")
    with open(target, "wb") as handle:
        handle.write(tarball(content, "xz"))
    print(target)


MAC_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>NetRADAR SOC</string>
  <key>CFBundleDisplayName</key><string>NetRADAR SOC</string>
  <key>CFBundleIdentifier</key><string>it.netradar.soc</string>
  <key>CFBundleVersion</key><string>{version}</string>
  <key>CFBundleShortVersionString</key><string>{version}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>netradar-soc</string>
  <key>CFBundleIconFile</key><string>netradar.icns</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
</dict></plist>
"""

# Cerca un Python abbastanza recente; -I impedisce di importare moduli dalla cartella corrente.
MAC_LAUNCHER = """#!/bin/sh
APP="$(cd "$(dirname "$0")/.." && pwd)/Resources"
for PY in /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [ -x "$PY" ] && "$PY" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    exec "$PY" -I -c 'import sys; sys.path.insert(0, sys.argv.pop(1)); from netradar.__main__ import main; sys.exit(main())' "$APP" "$@"
  fi
done
osascript -e 'display alert "NetRADAR SOC" message "Serve Python 3.9 o successivo. Scaricalo da python.org, poi riapri il programma."'
exit 1
"""

MAC_CAPTURE = """#!/bin/sh
# Avvio con i privilegi di cattura: chiede la password di amministratore.
DIR="$(cd "$(dirname "$0")" && pwd)"
for APP in "$DIR/NetRADAR SOC.app" "/Applications/NetRADAR SOC.app"; do
  [ -x "$APP/Contents/MacOS/netradar-soc" ] && exec sudo "$APP/Contents/MacOS/netradar-soc" "$@"
done
echo "NetRADAR SOC.app non trovata: trascinala in Applicazioni."
"""

MAC_README = """NetRADAR SOC per macOS (11 o successivo)

1. Installa Python 3.9 o successivo da https://www.python.org/downloads/macos/
2. Trascina "NetRADAR SOC" nella cartella Applicazioni.
3. L'app non e' firmata da Apple: al primo avvio clic destro sull'app, Apri, poi conferma.
   Su macOS 15: Impostazioni di Sistema > Privacy e sicurezza > Apri comunque.
4. Per analizzare i pacchetti apri "Avvia con cattura.command" e scrivi la password di amministratore.

Serve Chrome o Edge per la finestra dedicata; altrimenti si apre nel browser predefinito.
Questa versione non e' ancora stata provata su un Mac.
"""


def build_macos():
    import zipfile
    from PIL import Image
    icon = io.BytesIO()
    Image.open(os.path.join(HERE, "icon.ico")).convert("RGBA").resize((512, 512), Image.LANCZOS).save(icon, "ICNS")
    app = "NetRADAR SOC.app/Contents/"
    entries = [(app + "Info.plist", MAC_PLIST.format(version=__version__).encode(), 0o644),
               (app + "MacOS/netradar-soc", MAC_LAUNCHER.encode(), 0o755),
               (app + "Resources/netradar.icns", icon.getvalue(), 0o644),
               ("Avvia con cattura.command", MAC_CAPTURE.encode(), 0o755),
               ("LEGGIMI.txt", MAC_README.encode(), 0o644)]
    prefix = "usr/lib/netradar-soc/"                      # gli stessi file del programma del pacchetto Debian
    entries += [(app + "Resources/" + path[len(prefix):], data, mode) for path, data, mode in files() if path.startswith(prefix)]
    os.makedirs(DIST, exist_ok=True)
    target = os.path.join(DIST, f"NetRADAR-SOC-{__version__}-macos.zip")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data, mode in entries:
            info = zipfile.ZipInfo(path, time.localtime()[:6])
            info.create_system, info.compress_type = 3, zipfile.ZIP_DEFLATED      # permessi Unix conservati
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    print(target)


def build_exe():
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--noconsole", "--onedir",
                    "--name", "NetRADAR-SOC", "--icon", os.path.join(HERE, "icon.ico"),
                    "--add-data", f"{os.path.join(HERE, 'netradar', 'web')}{os.pathsep}netradar/web",
                    "--add-data", f"{os.path.join(HERE, 'netradar', 'data')}{os.pathsep}netradar/data",
                    "--distpath", DIST, "--workpath", os.path.join(DIST, "work"), "--specpath", os.path.join(DIST, "work"),
                    "--paths", HERE, os.path.join(HERE, "launcher.py")], check=True, cwd=HERE)


def build_setup():
    compiler = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Inno Setup 6", "ISCC.exe")
    subprocess.run([compiler, "/Qp", f"/DVersion={__version__}", f"/DSource={os.path.join(DIST, 'NetRADAR-SOC')}",
                    f"/O{DIST}", os.path.join(HERE, "setup.iss")], check=True, cwd=HERE)


if __name__ == "__main__":
    for target in sys.argv[1:] or ["deb"]:
        {"deb": build_deb, "arch": build_arch, "slackware": build_slackware, "macos": build_macos, "exe": build_exe, "setup": build_setup}[target]()
