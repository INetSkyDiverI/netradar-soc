"""Scoperta dei dispositivi della LAN (porting di NetScan.h): ARP, ping, TCP, nomi, classificazione."""

from __future__ import annotations

import ctypes
import gzip
import ipaddress
import os
import re
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import macos

MAX_HOSTS = 1024
PORTS = (21, 22, 23, 53, 80, 135, 139, 443, 445, 515, 548, 554, 631, 1400, 1883, 3389, 5000, 5555, 6668, 7000, 8000,
         8008, 8009, 8060, 8080, 8081, 8443, 9100, 9999, 32400, 49152, 55443, 62078)
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

VENDORS = {
    "Macchina virtuale": "000C29 001C14 005056 080027 525400 00155D",
    "Apple": "000393 000A27 000A95 000D93 001124 001451 0016CB 0017F2 0019E3 001B63 001EC2 0021E9 002241 002312 002332 "
             "002500 002608 040CCE 0452F3 1040F3 147DDA 183451 28CFDA 34159E 3C0754 403004 406C8F 4860BC 7C6D62 88665A "
             "8C8590 907240 9801A7 A483E7 ACBC32 B8098A F01898 F45C89 F81EDF FCFC48",
    "Raspberry Pi": "B827EB DCA632 E45F01 D83ADD 28CDC1 2CCF67",
    "Espressif": "18FE34 240AC4 246F28 2CF432 30AEA4 3C71BF 5CCF7F 600194 84F3EB 8CAAB5 A4CF12 BCDDC2 CC50E3 ECFABC",
    "Amazon": "40B4CD 44650D 6837E9 74C246 84D6D0 AC63BE F0D2F1 FCA183",
    "Google": "1CF29A 20DFB9 3C5AB4 48D6D5 546009 F4F5D8 F4F5E8",
    "Samsung": "0012FB 001632 001D25 08D42B 380197 5C0A5B 781FDB 8C7712 BC72B1 E8508B",
    "Xiaomi": "286C07 34CE00 508F4C 640980 64B473 7811DC 8CBEBE 98FAE3 F8A45F",
    "TP-Link": "14CC20 50C7BF 60E327 6466B3 704F57 8416F9 98DAC4 A42BB0 B04E26 C025E9 EC086B F4EC38",
    "Netgear": "00146C 001F33 20E52A 28C68E 9C3DCF A040A0 C03F0E",
    "AVM FRITZ!": "246511 3810D5 3CA62F 5C4979 BC0543 C80E14 E0286D",
    "Ubiquiti": "0418D6 24A43C 44D9E7 687251 7483C2 788A20 802AA8 B4FBE4 DC9FDB F09FC2 FCECDA",
    "D-Link": "00179A 001CF0 14D64D 1C7EE5 28107B C8BE19",
    "Zyxel": "001349 00A0C5 5CF4AB", "Sonos": "000E58 5CAAFD 949F3E B8E937", "Roku": "B0A737 D83134 DC3A5E",
    "Nintendo": "001F32 7CBB8A 98B6E9", "Epson": "0026AB 44D244 64EB8C", "Brother": "008077 30055C",
    "Canon": "001E8F 180CAC", "Hikvision": "4419B6 4CBD8F BCAD28 C056E3", "Dahua": "3CEF8C 4C11BF 9002A9",
    "MSI": "2CF05D D8BBC1", "Gigabyte": "B42E99", "ASRock": "7085C2",
}
OUI = {prefix: vendor for vendor, block in VENDORS.items() for prefix in block.split()}


def is_random_mac(mac: str) -> bool:
    return len(mac) > 1 and mac[1] in "26AE"


_IEEE: dict[str, str] = {}
_IEEE_LOADED = False


def ieee_table() -> dict[str, str]:
    """Registro IEEE dei produttori (netradar/data/oui.tsv.gz, creato da tools/build_oui.py); caricato alla prima richiesta."""
    global _IEEE_LOADED
    if not _IEEE_LOADED:
        _IEEE_LOADED = True
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "oui.tsv.gz")
        try:
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                for line in handle:
                    key, _, name = line.rstrip("\n").partition("\t")
                    if name:
                        _IEEE[key] = name
        except (OSError, EOFError, UnicodeError):
            pass
    return _IEEE


def vendor_for(mac: str) -> str:
    if is_random_mac(mac):
        return OUI.get(mac.replace(":", "")[:6].upper()) or "MAC privato (casuale)"
    key = mac.replace(":", "")[:6].upper()
    return OUI.get(key) or ieee_table().get(key, "")


# ---------------------------------------------------------------- interfacce e input

def local_adapters():
    """[{ip, prefix, gateway, mac, name}] con la rete con gateway per prima."""
    try:
        if sys.platform == "darwin":
            adapters = macos.adapters()
        else:
            adapters = _adapters_windows() if sys.platform == "win32" else _adapters_linux()
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        adapters = []
    adapters = [a for a in adapters if ipaddress.ip_address(a["ip"]).is_private and not a["ip"].startswith(("127.", "169.254."))]
    return sorted(adapters, key=lambda a: not a["gateway"])


def _adapters_windows():
    script = ("Get-NetIPConfiguration | Where-Object {$_.NetAdapter.Status -eq 'Up'} | ForEach-Object { "
              "foreach($a in $_.IPv4Address){ '{0}|{1}|{2}|{3}|{4}' -f $a.IPAddress,$a.PrefixLength,"
              "$_.IPv4DefaultGateway.NextHop,$_.NetAdapter.MacAddress,$_.InterfaceAlias } }")
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                         errors="replace", creationflags=NO_WINDOW, timeout=30).stdout
    result = []
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 5:
            result.append({"ip": parts[0], "prefix": int(parts[1]), "gateway": parts[2].split(" ")[0],
                           "mac": parts[3].replace("-", ":"), "name": parts[4]})
    return result


def _adapters_linux():
    import json
    addresses = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=10).stdout)
    routes = json.loads(subprocess.run(["ip", "-j", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=10).stdout or "[]")
    gateways = {r.get("dev"): r.get("gateway", "") for r in routes}
    result = []
    for item in addresses:
        for info in item.get("addr_info", []):
            if "UP" in item.get("flags", []) and item.get("ifname") != "lo":
                result.append({"ip": info["local"], "prefix": info["prefixlen"], "gateway": gateways.get(item["ifname"], ""),
                               "mac": item.get("address", "").upper(), "name": item["ifname"]})
    return result


def expand_input(text: str) -> list[str]:
    """192.168.1.0/24, 192.168.1.10-30, IP singoli; separati da spazi o ';'. Max 1024 indirizzi."""
    text = text.replace(",", ".").replace("\u2013", "-").replace("\u2014", "-")
    text = re.sub(r"\s*-\s*", "-", text)
    out: list[str] = []
    for token in re.split(r"[;\s]+", text.strip()):
        try:
            if "-" in token:
                first_text, last_text = token.split("-", 1)
                first = int(ipaddress.IPv4Address(first_text))
                if "." in last_text:
                    last = int(ipaddress.IPv4Address(last_text))
                else:
                    number = int(last_text)
                    if number <= 0:
                        continue
                    last = (first & 0xFFFFFF00) | number if (first & 0xFF) <= number <= 255 else first + number - 1
                out += [str(ipaddress.IPv4Address(v)) for v in range(first, min(last + 1, first + MAX_HOSTS))]
            elif "/" in token:
                network = ipaddress.IPv4Network(token, strict=False)
                if network.prefixlen < 22:
                    continue
                out += [str(a) for a in (network.hosts() if network.prefixlen < 31 else network)]
            elif token:
                out.append(str(ipaddress.IPv4Address(token)))
        except ValueError:
            continue
    return out[:MAX_HOSTS]


# ---------------------------------------------------------------- sonde

def arp_lookup(ip: str) -> str:
    if sys.platform == "win32":
        buffer = (ctypes.c_ubyte * 8)()
        length = ctypes.c_uint32(6)
        destination = struct.unpack("<I", socket.inet_aton(ip))[0]
        if ctypes.WinDLL("iphlpapi").SendARP(destination, 0, buffer, ctypes.byref(length)) == 0 and length.value == 6:
            return ":".join(f"{b:02X}" for b in buffer[:6])
        return ""
    if sys.platform == "darwin":
        return macos.arp_lookup(ip)
    try:                                    # la voce compare dopo un tentativo di connessione
        with open("/proc/net/arp", encoding="ascii") as handle:
            for line in handle.readlines()[1:]:
                fields = line.split()
                if fields[0] == ip and fields[2] != "0x0":
                    return fields[3].upper()
    except OSError:
        pass
    return ""


def ping(ip: str):
    """(latenza_ms, ttl) oppure (-1, 0). Usa il comando di sistema: non servono privilegi."""
    windows = sys.platform == "win32"
    wait = "800" if sys.platform == "darwin" else "1"          # -W: millisecondi su macOS, secondi su Linux
    command = ["ping", "-n", "1", "-w", "800", ip] if windows else ["ping", "-n", "-c", "1", "-W", wait, ip]
    try:
        out = subprocess.run(command, capture_output=True, text=True, errors="replace", creationflags=NO_WINDOW, timeout=4).stdout
    except (OSError, subprocess.SubprocessError):
        return -1, 0
    ttl = re.search(r"ttl[=](\d+)", out, re.I)
    elapsed = re.search(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", out, re.I)
    if not ttl or not elapsed:
        return -1, 0
    return int(float(elapsed.group(1).replace(",", "."))), int(ttl.group(1))


def open_ports(ip: str, timeout: float = 0.5):
    selector = selectors.DefaultSelector()
    found, first = [], -1
    start = time.monotonic()
    for port in PORTS:
        sock = socket.socket()
        sock.setblocking(False)
        try:
            sock.connect_ex((ip, port))
            selector.register(sock, selectors.EVENT_WRITE, port)
        except (OSError, ValueError):
            sock.close()
    while selector.get_map() and (left := timeout - (time.monotonic() - start)) > 0:
        for key, _ in selector.select(left):
            sock = key.fileobj
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                try:
                    sock.getpeername()
                    found.append(key.data)
                    if first < 0:
                        first = int((time.monotonic() - start) * 1000)
                except OSError:
                    pass
            selector.unregister(sock)
            sock.close()
    for key in list(selector.get_map().values()):
        key.fileobj.close()
    selector.close()
    return sorted(found), first


def _udp(ip: str, port: int, query: bytes, timeout: float = 0.4) -> bytes:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.send(query)
            return sock.recv(1500)
    except OSError:
        return b""


def netbios_name(ip: str) -> str:
    query = b"\x13\x37\0\0\0\x01\0\0\0\0\0\0\x20CK" + b"A" * 30 + b"\0\0\x21\0\x01"
    reply = _udp(ip, 137, query)
    if len(reply) < 57:
        return ""
    for n in range(reply[56]):
        entry = reply[57 + n * 18:75 + n * 18]
        if len(entry) == 18 and entry[15] == 0 and not entry[16] & 0x80:
            return entry[:15].decode("ascii", "replace").strip()
    return ""


def _dns_name(data: bytes, offset: int):
    labels, end = [], None
    for _ in range(64):
        length = data[offset]
        if length == 0:
            return ".".join(labels), end or offset + 1
        if length & 0xC0 == 0xC0:
            end = end or offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
    raise ValueError("nome DNS non valido")


def _mdns_query(ip: str, qname: str, timeout: float = 0.5):
    """Domanda mDNS unicast: ([nomi PTR], [dizionari TXT]) presi da tutte le sezioni della risposta."""
    query = b"\0\0\0\0\0\x01\0\0\0\0\0\0"
    for label in qname.split("."):
        query += bytes([len(label)]) + label.encode()
    reply = _udp(ip, 5353, query + b"\0\0\x0c\0\x01", timeout)
    pointers: list[str] = []
    texts: list[dict] = []
    try:
        questions, answers, authority, extra = struct.unpack_from("!4H", reply, 4)
        offset = 12
        for _ in range(questions):
            offset = _dns_name(reply, offset)[1] + 4
        for _ in range(answers + authority + extra):
            offset = _dns_name(reply, offset)[1]
            kind, length = struct.unpack_from("!H6xH", reply, offset)
            offset += 10
            if kind == 12:
                pointers.append(_dns_name(reply, offset)[0])
            elif kind == 16:
                fields, end = {}, offset
                while end < offset + length:
                    size = reply[end]
                    key, _, value = reply[end + 1:end + 1 + size].decode("utf-8", "replace").partition("=")
                    fields[key.lower()] = value
                    end += 1 + size
                texts.append(fields)
            offset += length
    except (struct.error, IndexError, ValueError):
        pass
    return pointers, texts


def mdns_name(ip: str) -> str:
    found = _mdns_query(ip, ipaddress.ip_address(ip).reverse_pointer, 0.4)[0]
    return found[0] if found else ""


def mdns_services(ip: str) -> list[str]:
    """Tipi di servizio annunciati dal dispositivo, es. ['_googlecast._tcp', '_airplay._tcp']."""
    return sorted({name.removesuffix(".local") for name in _mdns_query(ip, "_services._dns-sd._udp.local")[0]})


def cast_txt(ip: str):
    """(nome, modello) annunciati via mDNS da un dispositivo Google Cast (campi TXT fn e md)."""
    clean = lambda value: "".join(c for c in value if c.isprintable())[:48].strip()
    for fields in _mdns_query(ip, "_googlecast._tcp.local")[1]:
        if fields.get("fn") or fields.get("md"):
            return clean(fields.get("fn", "")), clean(fields.get("md", ""))
    return "", ""


def _http_get(ip: str, port: int, path: str = "/", timeout: float = 0.8, limit: int = 8192):
    """(intestazioni, corpo) di una GET semplice; stringhe vuote se la porta non risponde."""
    data = b""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(f"GET {path} HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetRADAR\r\nConnection: close\r\n\r\n".encode())
            while len(data) < limit:
                try:
                    chunk = sock.recv(2048)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
    except OSError:
        return "", ""
    head, _, body = data.partition(b"\r\n\r\n")
    return head.decode("latin-1", "replace"), body.decode("utf-8", "replace")


def cast_info(ip: str):
    """(nome, modello) di un dispositivo Google Cast dalla sua pagina di configurazione."""
    import json
    _, body = _http_get(ip, 8008, "/setup/eureka_info?options=detail")
    try:
        data = json.loads(body)
    except ValueError:
        return "", ""
    detail = data.get("detail") if isinstance(data.get("detail"), dict) else {}
    clean = lambda value: "".join(c for c in str(value or "") if c.isprintable())[:48].strip()
    return clean(data.get("name")), clean(detail.get("model_name") or data.get("model_name"))


def ssdp_info(ip: str):
    """(testo identificativo, nome amichevole) UPnP: intestazione SERVER, produttore, modello."""
    reply = _udp(ip, 1900, b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n', 0.6)
    if not reply:
        return "", ""
    friendly = ""
    text = reply.decode("latin-1", "replace")
    parts = [m.group(1).strip() for m in re.finditer(r"^(?:SERVER|ST):\s*(.+)$", text, re.I | re.M)]
    location = re.search(r"^LOCATION:\s*http://([\d.]+):(\d+)(/\S*)", text, re.I | re.M)
    if location and location.group(1) == ip:            # si segue solo l'indirizzo che ha risposto
        _, xml = _http_get(ip, int(location.group(2)), location.group(3), 0.8, 16384)
        for tag in ("friendlyName", "manufacturer", "modelName", "deviceType"):
            found = re.search(rf"<{tag}>([^<]{{1,80}})</{tag}>", xml)
            if found:
                parts.append(found.group(1).strip())
                if tag == "friendlyName":
                    friendly = found.group(1).strip()
    return " | ".join(parts)[:300], friendly


def web_banner(ip: str, ports: set) -> str:
    """Intestazione Server e titolo della pagina web del dispositivo."""
    for port in (80, 8080, 8008, 8000, 8081):
        if port in ports:
            head, body = _http_get(ip, port)
            server = re.search(r"^Server:\s*(.+)$", head, re.I | re.M)
            title = re.search(r"<title[^>]*>([^<]{1,80})", body, re.I)
            text = " ".join(part.group(1).strip() for part in (server, title) if part)
            if text:
                return text
    return ""


def generic_name(name: str) -> bool:
    """Nomi assegnati dal router (Host-002.homenet...), che non dicono cosa sia il dispositivo."""
    return bool(re.match(r"(?i)(host|dhcp|client|unknown|android)-?\d+(\.|$)", name)) or "homenet" in name.lower()


def fingerprint(host: dict):
    """Sonde attive (Cast, UPnP, mDNS, web) per i dispositivi che il solo MAC e le porte non spiegano."""
    ip, ports = host["ip"], set(host["ports"])
    info = []
    upnp, friendly = ssdp_info(ip)
    services = mdns_services(ip)
    cast_name, model = ("", "")
    if ports & {8008, 8009} or "_googlecast._tcp" in services:
        cast_name, model = cast_txt(ip)
        if not (cast_name or model):
            cast_name, model = cast_info(ip)
    banner = web_banner(ip, ports)
    info += [text for text in (upnp, banner) if text]
    host["model"] = model or host.get("model", "")
    host["services"] = services
    host["info"] = " | ".join(info)
    if not host["name"] or generic_name(host["name"]):
        better = "".join(c for c in (cast_name or friendly) if c.isprintable())[:64]
        host["name"] = better or host["name"]


# Tipo probabile dal produttore del MAC (registro IEEE): la prima regola che corrisponde vale. (espressione, tipo, punti)
VENDOR_KINDS = (
    (r"^apple", "Apple", 75),
    (r"raspberry", "Linux/Unix", 85),
    (r"synology|qnap|asustor|terramaster|western digital|buffalo", "Linux/Unix", 70),
    (r"espressif|sonos|tuya|shelly|allterco|itead|yeelight|lifx|signify|philips lighting|innr|ikea of sweden|xiaomi communications.*iot|aqara|lumi united", "IoT", 90),
    (r"hikvision|dahua|axis comm|reolink|foscam|vivotek|ezviz|amcrest|uniview|hanwha|mobotix|lorex|annke|tiandy|zhejiang uniview", "Telecamera", 110),
    (r"epson|brother|canon|xerox|ricoh|kyocera|lexmark|konica|oki data|zebra tech|dymo", "Stampante", 70),
    (r"^roku", "Web TV", 100),
    (r"vestel|vizio|hisense|^tcl|skyworth|changhong|konka|tpv |loewe|grundig|funai|arcelik|beko", "Web TV", 70),
    (r"^lg electronics|^sony|panasonic|^sharp|^philips|toshiba", "Web TV", 45),
    (r"samsung|xiaomi|huawei|honor device|oneplus|oppo|vivo mobile|realme|motorola|tecno|infinix|nothing tech|hmd global|nokia mobile|lenovo mobile", "Android", 55),
    (r"amazon|google|nest|wyze|^ring |ecobee", "IoT", 40),
    (r"tp-link|netgear|avm|fritz|ubiquiti|d-link|zyxel|mikrotik|routerboard|cisco|sagemcom|technicolor|arcadyan|askey|gemtek|gaoshengda|"
     r"zte|tenda|linksys|belkin|draytek|juniper|aruba|ruckus|eero|sercomm|netcomm|actiontec|calix|nokia shanghai|alcatel|fiberhome|ubee|hitron|"
     r"thomson|mercusys|comtrend|mitrastar|zhone|edimax|trendnet|totolink|cambium|engenius|ip-com|compal broadband|sky ?cp|hui zhou", "Router", 60),
    (r"micro-star|^msi|gigabyte|asrock|asustek|^acer|^dell|hewlett|^hp |lenovo|fujitsu|microsoft|intel|compal|quanta|wistron|liteon|azurewave|"
     r"foxconn|hon hai|killer networks|realtek", "Windows", 45),
)

# Parole trovate nelle risposte UPnP, mDNS, Cast e web: (espressione, tipo, punti, motivo).
INFO_RULES = (
    (r"chromecast|googlecast|androidtvremote|webos|tizen|bravia|\broku\b|fire ?tv|mediarenderer|smart ?tv|apple ?tv|\bdial\b", "Web TV", 110, "servizio TV"),
    (r"google home|home mini|nest|sonos|\becho\b|alexa|_hap\.|homekit|shelly|tasmota|tuya|philips hue|hue bridge|_spotify-connect|esphome", "IoT", 100, "servizio smart home"),
    (r"printer|_ipp\.|_ipps\.|_printer\.|_pdl-datastream|laserjet|officejet|deskjet|_scanner\.", "Stampante", 110, "servizio di stampa"),
    (r"camera|ipcam|onvif|hikvision|dahua|reolink|_rtsp\.", "Telecamera", 100, "servizio telecamera"),
    (r"internetgatewaydevice|\brouter\b|gateway|fritz|openwrt|routeros|mikrotik|dd-wrt", "Router", 80, "servizio router"),
    (r"windows|microsoft", "Windows", 70, "risposta Windows"),
    (r"_apple-mobdev2|_companion-link|_airdrop|iphone|ipad|macbook|_sleep-proxy", "Apple", 100, "servizio Apple"),
    (r"android", "Android", 70, "risposta Android"),
    (r"synology|qnap|\bnas\b|_afpovertcp|openssh|ubuntu|debian|linux|raspberry|_workstation\.|_ssh\.", "Linux/Unix", 60, "servizio Linux"),
)


def classify(host: dict) -> str:
    """Tipo di dispositivo a punteggio; riempie confidence ed evidence."""
    scores: dict[str, int] = {}
    evidence: list[str] = []

    def add(kind, points, why=""):
        scores[kind] = scores.get(kind, 0) + points
        if why and why not in evidence:
            evidence.append(why)

    name, vendor, ports, ttl = host["name"].lower(), host["vendor"], set(host["ports"]), host["ttl"]
    words = set(re.findall(r"[a-z]+", name))

    def has(*needles):
        return any(n in name for n in needles)

    if host["gateway"]:
        add("Router", 160, "gateway predefinito")
    if has("router", "gateway", "fritz", "openwrt", "fastgate", "timhub", "vodafonestation", "access point"):
        add("Router", 90, "nome router")
    if has("switch", "sw-") and "nintendo" not in name:
        add("Switch", 90, "nome switch")
    if has("desktop-", "laptop-", "windows", "surface") or words & {"pc", "win"}:
        add("Windows", 75, "nome Windows")
    if has("iphone", "ipad", "macbook", "imac", "mac-mini", "airpods", "apple-watch", "homepod"):
        add("Apple", 100, "nome Apple")
    if has("android", "galaxy", "redmi", "xiaomi", "huawei", "oneplus", "pixel-", "oppo", "realme", "nubia", "z2351n", "motorola"):
        add("Android", 90, "nome Android")
    if has("chromecast", "firetv", "fire-tv", "tvbox", "tv-box", "decoder", "webos", "bravia", "smarttv", "androidtv",
           "android-tv", "roku", "appletv", "apple-tv") or words & {"tv", "webtv"}:
        add("Web TV", 140, "nome TV o decoder")
    if has("printer", "laserjet", "officejet", "deskjet", "epson", "brother", "brn", "canon", "stampante"):
        add("Stampante", 100, "nome stampante")
    if has("camera", "ipcam", "webcam", "hikvision", "dahua", "reolink") or words & {"cam", "nvr", "dvr"}:
        add("Telecamera", 100, "nome telecamera")
    if has("esp_", "esp-", "shelly", "sonoff", "tasmota", "tuya", "wled", "echo-", "alexa"):
        add("IoT", 100, "nome smart home")
    if has("linux", "debian", "ubuntu", "raspberry", "raspi", "pi-hole", "synology", "qnap", "truenas", "proxmox"):
        add("Linux/Unix", 90, "nome Linux")
    for pattern, kind, points in VENDOR_KINDS:
        if vendor and re.search(pattern, vendor.lower()):
            add(kind, points, f"MAC {vendor}")
            break
    if ttl:
        if ttl <= 64:
            add("Linux/Unix", 36, "TTL 64")
            add("Android", 22)
            add("Apple", 20)
        elif ttl <= 128:
            add("Windows", 50, "TTL 128")
        else:
            add("Router", 40, "TTL 255")
    for wanted, kind, points, why in (({3389}, "Windows", 90, "RDP"), ({135}, "Windows", 55, "RPC"), ({445}, "Windows", 35, "SMB"),
                                      ({62078}, "Apple", 120, "porta sync iOS"), ({7000}, "Apple", 35, "AirPlay"),
                                      ({9100}, "Stampante", 100, "stampa RAW"),
                                      ({631}, "Stampante", 55, "IPP"), ({554}, "Telecamera", 75, "RTSP"), ({5555}, "Android", 70, "ADB"),
                                      ({1883}, "IoT", 45, "MQTT"), ({1400}, "IoT", 100, "porta Sonos"),
                                      ({8060}, "Web TV", 110, "controllo Roku"), ({6668}, "IoT", 90, "porta Tuya"),
                                      ({55443}, "IoT", 80, "porta Yeelight"), ({9999}, "IoT", 60, "porta Kasa"), ({53, 80}, "Router", 45, "DNS e web admin"), ({22}, "Linux/Unix", 30, "SSH")):
        if wanted <= ports:
            add(kind, points, why)
    info = " ".join([host.get("model", ""), host.get("info", ""), " ".join(host.get("services", []))]).lower()
    speaker = re.search(r"google home|home mini|home max|nest (mini|audio|hub)|speaker", info)
    if ports & {8008, 8009} and not speaker:
        add("Web TV", 120, "porta Cast")
    for pattern, kind, points, why in INFO_RULES:
        found = re.search(pattern, info)
        if found:
            add(kind, points, f"{why}: {found.group(0).strip('_ ')}")
    if speaker:
        add("IoT", 130, "altoparlante o display smart")
    if is_random_mac(host["mac"]) and not host["gateway"] and ttl <= 64 and not ports:
        add("Smartphone", 60, "MAC privato senza servizi")
    if host["gateway"] and (has("iphone", "androidap", "hotspot") or host["ip"].startswith(("172.20.10.", "192.168.43.", "192.168.137."))):
        add("Hotspot", 320, "tethering")
    if host["self"]:
        scores, evidence = {{"win32": "Windows", "darwin": "Apple"}.get(sys.platform, "Linux/Unix"): 99}, ["questo computer"]

    kind, score = max(scores.items(), key=lambda kv: kv[1], default=("Sconosciuto", 0))
    host["type"] = kind if score >= 36 else "Sconosciuto"
    host["confidence"] = min(score, 99)
    if host["type"] == "Sconosciuto" and host["mac"]:
        if is_random_mac(host["mac"]):
            evidence.append("MAC privato senza servizi")
        elif vendor:
            evidence.append(f"produttore {vendor}")
        else:
            evidence.append(f"produttore non in elenco (OUI {host['mac'][:8]})")
    host["evidence"] = ", ".join(evidence) or "segnali deboli"
    return host["type"]


def probe(ip: str, adapters: list[dict]):
    """Interroga un indirizzo; ritorna il dizionario del dispositivo o None se assente."""
    me = next((a for a in adapters if a["ip"] == ip), None)
    address = ipaddress.ip_address(ip)
    on_link = any(address in ipaddress.ip_network(f"{a['ip']}/{a['prefix']}", strict=False) for a in adapters)
    host = {"ip": ip, "mac": me["mac"] if me else "", "name": socket.gethostname() if me else "", "ports": [], "ttl": 0,
            "latency": 0 if me else -1, "gateway": any(a["gateway"] == ip for a in adapters), "self": bool(me)}
    if on_link and not me and sys.platform == "win32":
        host["mac"] = arp_lookup(ip)
        if not host["mac"]:
            return None
    if not me:
        host["latency"], host["ttl"] = ping(ip)
    host["ports"], connect_ms = open_ports(ip, 0.5 if address.is_private else 1.0)
    if on_link and not me and not host["mac"]:
        host["mac"] = arp_lookup(ip)
    if host["latency"] < 0:
        host["latency"] = connect_ms
    if not me and not host["mac"] and host["latency"] < 0 and not host["ports"]:
        return None
    if not host["name"]:
        try:
            host["name"] = socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)[0]
        except OSError:
            pass
    if address.is_private and not host["name"]:
        host["name"] = mdns_name(ip) or netbios_name(ip)
    host["name"] = "" if host["name"] == ip else "".join(c for c in host["name"] if c.isprintable())[:64]
    host["vendor"] = vendor_for(host["mac"])
    classify(host)
    if not me and address.is_private and (host["type"] == "Sconosciuto" or host["confidence"] < 90 or not host["name"] or generic_name(host["name"])):
        fingerprint(host)                               # ricontrollo attivo solo per i casi dubbi
        classify(host)
    return host


def scan(addresses: list[str], on_host, on_progress, stop: threading.Event, adapters: list[dict] | None = None):
    adapters = adapters if adapters is not None else local_adapters()
    done = 0
    lock = threading.Lock()

    def work(ip):
        nonlocal done
        if stop.is_set():
            return
        host = probe(ip, adapters)
        with lock:
            done += 1
            on_progress(done, len(addresses))
        on_host(ip, host)

    with ThreadPoolExecutor(max_workers=48) as pool:
        list(pool.map(work, addresses))
