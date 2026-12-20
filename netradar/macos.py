"""Parti specifiche di macOS: rete locale, connessioni e Wi-Fi letti dai comandi di sistema."""

from __future__ import annotations

import json
import re
import subprocess


def _run(command: list, timeout: float = 10) -> str:
    return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout).stdout


def parse_ifconfig(text: str, gateways: dict) -> list[dict]:
    """[{ip, prefix, gateway, mac, name}] dalle interfacce attive (loopback escluso)."""
    result = []
    for block in re.split(r"(?m)^(?=\S)", text):
        head = re.match(r"(\S+): flags=\w+<([^>]*)>", block)
        if not head or head[1] == "lo0" or "UP" not in head[2].split(","):
            continue
        mac = re.search(r"\n\s+ether ([0-9a-f:]{17})", block)
        for ip, mask in re.findall(r"\n\s+inet (\d+\.\d+\.\d+\.\d+)(?: --> \S+)? netmask 0x([0-9a-f]{8})", block):
            result.append({"ip": ip, "prefix": bin(int(mask, 16)).count("1"), "gateway": gateways.get(head[1], ""),
                           "mac": mac[1].upper() if mac else "", "name": head[1]})
    return result


def parse_default_routes(text: str) -> dict:
    """{interfaccia: gateway} dall'uscita di `netstat -rn -f inet`."""
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[0] == "default" and re.fullmatch(r"[\d.]+", fields[1]):
            result.setdefault(fields[3], fields[1])
    return result


def adapters() -> list[dict]:
    return parse_ifconfig(_run(["/sbin/ifconfig"]), parse_default_routes(_run(["/usr/sbin/netstat", "-rn", "-f", "inet"])))


def parse_arp(text: str) -> str:
    found = re.search(r" at ((?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}) ", text)
    # macOS scrive i byte senza lo zero iniziale (a:b:c:...)
    return ":".join(part.zfill(2) for part in found[1].split(":")).upper() if found else ""


def arp_lookup(ip: str) -> str:
    try:
        return parse_arp(_run(["/usr/sbin/arp", "-n", ip], 4))
    except (OSError, subprocess.SubprocessError):
        return ""


def _endpoint(text: str) -> str:
    """netstat di macOS separa la porta con un punto: 192.168.1.5.52000 -> 192.168.1.5:52000."""
    address, port = text.rsplit(".", 1)
    return f"{address.split('%')[0]}:{port}"


def parse_netstat(text: str):
    """Ritorna (connessioni stabilite, porte in ascolto) da `netstat -an -p tcp`."""
    rows, listening = [], set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or not fields[0].startswith("tcp"):
            continue
        if fields[5] == "LISTEN":
            listening.add(fields[3].rsplit(".", 1)[1])
        elif fields[5] == "ESTABLISHED":
            rows.append({"local": _endpoint(fields[3]), "remote": _endpoint(fields[4]), "pid": ""})
    return rows, listening


def tcp_connections():
    return parse_netstat(_run(["/usr/sbin/netstat", "-an", "-p", "tcp"]))


def _wifi_interfaces() -> list[dict]:
    data = json.loads(_run(["/usr/sbin/system_profiler", "-json", "SPAirPortDataType"], 40) or "{}")
    return [item for group in data.get("SPAirPortDataType", []) for item in group.get("spairport_airport_interfaces", [])]


def parse_network(item: dict):
    """Un elemento di system_profiler -> (ssid, rssi, canale, MHz, sicurezza) oppure None senza segnale."""
    signal = re.match(r"\s*(-\d+)", str(item.get("spairport_signal_noise", "")))
    channel = re.match(r"\s*(\d+)(?:\s*\((\d)GHz)?", str(item.get("spairport_network_channel", "")))
    if not signal or not channel:
        return None
    number, band = int(channel[1]), channel[2] or ("2" if int(channel[1]) <= 14 else "5")
    if band == "6":
        mhz = 5950 + 5 * number
    elif band == "2":
        mhz = 2484 if number == 14 else 2407 + 5 * number
    else:
        mhz = 5000 + 5 * number
    mode = str(item.get("spairport_security_mode", "")).lower()
    security = ("WPA3" if "wpa3" in mode else "WPA2" if "wpa2" in mode else "WPA" if "wpa" in mode else
                "WEP" if "wep" in mode else "Aperta" if "none" in mode else "Sconosciuta")
    return str(item.get("_name", "")), int(signal[1]), number, mhz, security


def wifi_networks() -> list[tuple]:
    found = []
    interfaces = _wifi_interfaces()
    if not interfaces:
        raise OSError("Nessuna scheda Wi-Fi presente.")
    for interface in interfaces:
        listed = list(interface.get("spairport_airport_other_local_wireless_networks", []))
        current = interface.get("spairport_current_network_information")
        for item in ([current] if current else []) + listed:
            network = parse_network(item)
            if network:
                found.append(network)
    return found


def current_ssid() -> str:
    for interface in _wifi_interfaces():
        current = interface.get("spairport_current_network_information")
        if current:
            return str(current.get("_name", ""))
    return ""
