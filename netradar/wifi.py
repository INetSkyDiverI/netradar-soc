"""Inventario passivo delle reti Wi-Fi visibili. Nessun collegamento, nessuna intercettazione."""

from __future__ import annotations

import ctypes
import shutil
import subprocess
import sys
import time
import urllib.request

from . import macos

OPEN_KINDS = ("Aperta", "OWE")      # senza password; OWE cifra il traffico, la rete aperta no


def channel_for(mhz: int):
    if mhz == 2484:
        return 14, "2.4 GHz"
    if 2400 <= mhz < 2500:
        return (mhz - 2407) // 5, "2.4 GHz"
    if 5925 <= mhz <= 7125:
        return 2 if mhz == 5935 else (mhz - 5950) // 5, "6 GHz"
    if 4900 <= mhz < 5925:
        return (mhz - 5000) // 5, "5 GHz"
    return 0, "?"


def security_from_ies(privacy: bool, ies: bytes) -> str:
    """Classifica la sicurezza dagli Information Element del beacon (IEEE 802.11)."""
    akms, wpa1, i = set(), False, 0
    while i + 2 <= len(ies):
        kind, length = ies[i], ies[i + 1]
        body = ies[i + 2:i + 2 + length]
        i += 2 + length
        if len(body) < length:
            break
        if kind == 48 and len(body) >= 8:                       # RSN
            pairwise = int.from_bytes(body[6:8], "little")
            position = 8 + 4 * pairwise
            count = int.from_bytes(body[position:position + 2], "little")
            for n in range(min(count, 16)):
                suite = body[position + 2 + 4 * n:position + 6 + 4 * n]
                if len(suite) == 4 and suite[:3] == b"\x00\x0f\xac":
                    akms.add(suite[3])
        elif kind == 221 and body.startswith(b"\x00\x50\xf2\x01"):
            wpa1 = True
    if 18 in akms:
        return "OWE"
    sae, psk, enterprise = akms & {8, 9, 24, 25}, akms & {2, 4, 6}, akms & {1, 3, 5, 11, 12, 13}
    if sae and psk:
        return "WPA2/WPA3"
    if sae:
        return "WPA3"
    if enterprise:
        return "Enterprise"
    if psk:
        return "WPA2"
    if wpa1:
        return "WPA"
    if akms:
        return "Protetta"
    return "WEP" if privacy else "Aperta"


def quality_from_dbm(dbm: int) -> int:
    return max(0, min(100, 2 * (dbm + 100)))


def make_network(bssid, ssid, rssi, quality, mhz, security):
    channel, band = channel_for(mhz)
    clean = "".join(c for c in ssid if c.isprintable())[:32]
    return {"bssid": bssid.upper(), "ssid": clean or "(SSID nascosto)", "rssi": rssi, "quality": quality,
            "frequency": mhz, "channel": channel, "band": band, "security": security}


def scan(wait: float = 3.0):
    """Ritorna (reti, errore)."""
    try:
        if sys.platform == "win32":
            return _scan_windows(wait), ""
        if sys.platform == "darwin":
            return _scan_macos(), ""
        return _scan_linux()
    except (OSError, subprocess.SubprocessError) as exc:
        return [], str(exc)


# ---------------------------------------------------------------------- Windows

class GUID(ctypes.Structure):
    _fields_ = [("data", ctypes.c_ubyte * 16)]


class InterfaceInfo(ctypes.Structure):
    _fields_ = [("guid", GUID), ("description", ctypes.c_wchar * 256), ("state", ctypes.c_uint)]


class InterfaceList(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32), ("index", ctypes.c_uint32), ("items", InterfaceInfo * 1)]


class Ssid(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("value", ctypes.c_ubyte * 32)]


class RateSet(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("rates", ctypes.c_ushort * 126)]


class BssEntry(ctypes.Structure):
    _fields_ = [("ssid", Ssid), ("phy_id", ctypes.c_uint32), ("bssid", ctypes.c_ubyte * 6), ("bss_type", ctypes.c_uint),
                ("phy_type", ctypes.c_uint), ("rssi", ctypes.c_long), ("quality", ctypes.c_uint32),
                ("in_reg_domain", ctypes.c_ubyte), ("beacon_period", ctypes.c_ushort), ("timestamp", ctypes.c_uint64),
                ("host_timestamp", ctypes.c_uint64), ("capability", ctypes.c_ushort), ("frequency_khz", ctypes.c_uint32),
                ("rate_set", RateSet), ("ie_offset", ctypes.c_uint32), ("ie_size", ctypes.c_uint32)]


class BssList(ctypes.Structure):
    _fields_ = [("total_size", ctypes.c_uint32), ("count", ctypes.c_uint32), ("items", BssEntry * 1)]


def _scan_windows(wait):
    api = ctypes.WinDLL("wlanapi")
    handle, version = ctypes.c_void_p(), ctypes.c_uint32()
    if api.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle)) != 0:
        raise OSError("Servizio WLAN non disponibile (nessuna scheda Wi-Fi?).")
    networks = []
    try:
        interfaces = ctypes.POINTER(InterfaceList)()
        if api.WlanEnumInterfaces(handle, None, ctypes.byref(interfaces)) != 0:
            raise OSError("Impossibile elencare le schede Wi-Fi.")
        try:
            count = interfaces.contents.count
            if not count:
                raise OSError("Nessuna scheda Wi-Fi presente.")
            array = (InterfaceInfo * count).from_address(ctypes.addressof(interfaces.contents.items))
            for item in array:
                api.WlanScan(handle, ctypes.byref(item.guid), None, None, None)
            time.sleep(wait)
            for item in array:
                pointer = ctypes.POINTER(BssList)()
                code = api.WlanGetNetworkBssList(handle, ctypes.byref(item.guid), None, 3, False, None, ctypes.byref(pointer))
                if code == 5:
                    raise OSError("Accesso negato: abilita la posizione in Impostazioni > Privacy > Posizione.")
                if code != 0:
                    continue
                try:
                    networks += _read_bss(pointer)
                finally:
                    api.WlanFreeMemory(pointer)
        finally:
            api.WlanFreeMemory(interfaces)
    finally:
        api.WlanCloseHandle(handle, None)
    return networks


def _read_bss(pointer):
    total = pointer.contents.count
    base = ctypes.addressof(pointer.contents.items)
    result = []
    for n in range(total):
        address = base + n * ctypes.sizeof(BssEntry)
        entry = BssEntry.from_address(address)
        ssid = bytes(entry.ssid.value[:min(entry.ssid.length, 32)]).decode("utf-8", "replace")
        ies = ctypes.string_at(address + entry.ie_offset, min(entry.ie_size, 4096))
        bssid = ":".join(f"{b:02X}" for b in entry.bssid)
        result.append(make_network(bssid, ssid, int(entry.rssi), int(entry.quality), entry.frequency_khz // 1000,
                                   security_from_ies(bool(entry.capability & 0x10), ies)))
    return result


# ---------------------------------------------------------------------- Linux

def parse_nmcli(text: str):
    networks = []
    for line in text.splitlines():
        fields, current, escaped = [], "", False
        for char in line:
            if escaped:
                current, escaped = current + char, False
            elif char == "\\":
                escaped = True
            elif char == ":":
                fields.append(current)
                current = ""
            else:
                current += char
        fields.append(current)
        if len(fields) < 5:
            continue
        bssid, ssid, frequency, signal, security = fields[:5]
        try:
            mhz, quality = int(frequency.split()[0]), int(signal)
        except (ValueError, IndexError):
            continue
        upper = security.upper()
        kind = ("OWE" if "OWE" in upper else "Enterprise" if "802.1X" in upper else
                "WPA2/WPA3" if "WPA3" in upper and "WPA2" in upper else "WPA3" if "WPA3" in upper else
                "WPA2" if "WPA2" in upper else "WPA" if "WPA" in upper else "WEP" if "WEP" in upper else "Aperta")
        # nmcli fornisce solo la qualita': i dBm sono una stima.
        networks.append(make_network(bssid, ssid, quality // 2 - 100, quality, mhz, kind))
    return networks


def parse_iw(text: str):
    networks, item = [], None

    def close():
        if item:
            security = security_from_ies(item["privacy"], b"")
            suites = item["akm"].upper()
            if "OWE" in suites:
                security = "OWE"
            elif "SAE" in suites:
                security = "WPA2/WPA3" if "PSK" in suites else "WPA3"
            elif "802.1X" in suites:
                security = "Enterprise"
            elif "PSK" in suites:
                security = "WPA2" if item["rsn"] else "WPA"
            networks.append(make_network(item["bssid"], item["ssid"], item["rssi"], quality_from_dbm(item["rssi"]),
                                         item["freq"], security))

    for line in text.splitlines():
        stripped = line.strip()
        if line.startswith("BSS "):
            close()
            item = {"bssid": line[4:21], "ssid": "", "freq": 0, "rssi": -100, "privacy": False, "akm": "", "rsn": False}
        elif item is None:
            continue
        elif stripped.startswith("freq:"):
            item["freq"] = int(float(stripped.split()[1]))
        elif stripped.startswith("signal:"):
            item["rssi"] = int(float(stripped.split()[1]))
        elif stripped.startswith("SSID:"):
            item["ssid"] = stripped[5:].strip()
        elif stripped.startswith("capability:"):
            item["privacy"] = "Privacy" in stripped
        elif stripped.startswith("RSN:"):
            item["rsn"] = True
        elif stripped.startswith("* Authentication suites:"):
            item["akm"] += stripped
    close()
    return networks


def _scan_linux():
    if shutil.which("nmcli"):
        result = subprocess.run(["nmcli", "-t", "-f", "BSSID,SSID,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"],
                                capture_output=True, text=True, errors="replace", timeout=30)
        if result.returncode == 0:
            return parse_nmcli(result.stdout), ""
    if not shutil.which("iw"):
        return [], "Installa 'iw' o NetworkManager per la scansione Wi-Fi."
    listing = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=10).stdout
    interfaces = [line.split()[1] for line in listing.splitlines() if line.strip().startswith("Interface ")]
    if not interfaces:
        return [], "Nessuna scheda Wi-Fi presente."
    networks, error = [], ""
    for name in interfaces:
        result = subprocess.run(["iw", "dev", name, "scan"], capture_output=True, text=True, errors="replace", timeout=30)
        if result.returncode == 0:
            networks += parse_iw(result.stdout)
        else:
            error = "La scansione con iw richiede i privilegi di root."
    return networks, error


# ---------------------------------------------------------------------- macOS

def _scan_macos():
    # macOS non comunica il BSSID: al suo posto un'etichetta stabile per rete e canale
    return [make_network(f"n/d {ssid} ch{channel}", ssid, rssi, quality_from_dbm(rssi), mhz, security)
            for ssid, rssi, channel, mhz, security in macos.wifi_networks()]


# ---------------------------------------------------------------------- captive portal

def check_captive_portal() -> str:
    """Solo per la rete a cui si e' gia' collegati e solo su richiesta dell'utente."""
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    try:
        with opener.open("http://www.msftconnecttest.com/connecttest.txt", timeout=5) as response:
            return "nessuno" if response.read(64) == b"Microsoft Connect Test" else "rilevato"
    except urllib.error.HTTPError as exc:
        return "rilevato" if exc.code in (301, 302, 303, 307, 511) else "non verificabile"
    except OSError:
        return "non verificabile"


def current_ssid() -> str:
    try:
        if sys.platform == "win32":
            out = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True, errors="replace",
                                 creationflags=subprocess.CREATE_NO_WINDOW, timeout=10).stdout
            for line in out.splitlines():
                key, _, value = line.partition(":")
                if key.strip() == "SSID":
                    return value.strip()
        elif sys.platform == "darwin":
            return macos.current_ssid()
        elif shutil.which("iwgetid"):
            return subprocess.run(["iwgetid", "-r"], capture_output=True, text=True, timeout=10).stdout.strip()
        elif shutil.which("nmcli"):
            out = subprocess.run(["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"], capture_output=True, text=True, timeout=10).stdout
            for line in out.splitlines():
                if line.startswith("yes:"):
                    return line[4:]
    except (OSError, subprocess.SubprocessError):
        pass
    return ""
