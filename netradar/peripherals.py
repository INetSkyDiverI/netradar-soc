"""Dispositivi collegati al computer su cui gira il programma: USB, Bluetooth, monitor, dischi, audio, ingresso."""

from __future__ import annotations

import glob
import json
import os
import subprocess
import sys

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Solo lettura: nome, classe e stato dei dispositivi presenti. Nessun numero di serie viene restituito.
SCRIPT = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$classes = 'Monitor','DiskDrive','Keyboard','Mouse','Camera','Image','AudioEndpoint','Net','Printer','WPD','Bluetooth'
Get-PnpDevice -PresentOnly -Status OK -ErrorAction SilentlyContinue |
  Where-Object { $_.Class -in $classes -or $_.InstanceId -like 'USB\*' } |
  ForEach-Object {
    $link = $null
    if ($_.InstanceId -match '^BTH(ENUM|LE)\\DEV_') {
      $link = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName '{83DA6326-97A6-4088-9453-A1923F573B29} 15').Data
    }
    [pscustomobject]@{ class = $_.Class; name = $_.FriendlyName; id = $_.InstanceId; maker = $_.Manufacturer; connected = $link }
  } | ConvertTo-Json -Compress
"""

GROUPS = {"Monitor": "Monitor", "DiskDrive": "Dischi", "Keyboard": "Tastiere", "Mouse": "Mouse e touchpad",
          "Camera": "Fotocamere", "Image": "Fotocamere", "AudioEndpoint": "Audio", "Net": "Schede di rete",
          "Printer": "Stampanti", "WPD": "Telefoni e memorie", "Bluetooth": "Bluetooth"}
# componenti interni di Windows e nodi di servizio: non sono cose che l'utente ha collegato
NOISE = ("root hub", "hub radice", "hub usb", "usb hub", "composite", "composito", "host controller", "enumerator", "enumeratore",
         "rfcomm", "wan miniport", "virtual", "kernel debug", "microsoft wi-fi direct", "generic attribute",
         "attributo generico", "avrcp", "gatt")


def parse_windows(text: str) -> list[dict]:
    data = json.loads(text) if text.strip() else []
    found = {}
    for item in [data] if isinstance(data, dict) else data:
        name, ident = str(item.get("name") or "").strip(), str(item.get("id") or "")
        kind = str(item.get("class") or "")
        if not name or any(word in name.lower() for word in NOISE) or ident.startswith(("ROOT\\", "SWD\\MS")):
            continue
        if ident.startswith(("BTHENUM\\", "BTHLE\\")):
            if "\\DEV_" not in ident or item.get("connected") is not True:     # solo quelli collegati adesso
                continue
            group = "Bluetooth"
        elif kind == "Bluetooth":
            group = "Schede di rete"                                           # l'adattatore del PC
        else:
            group = GROUPS.get(kind, "Altri USB")
        bus = "Bluetooth" if group == "Bluetooth" else "USB" if ident.startswith("USB") else ""
        found.setdefault((group, name), {"group": group, "name": name, "maker": str(item.get("maker") or ""), "bus": bus})
    return sorted(found.values(), key=lambda d: (d["group"], d["name"].lower()))


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def linux(root: str = "/sys") -> list[dict]:
    found = []
    for folder in glob.glob(os.path.join(root, "bus/usb/devices/*")):
        name = _read(os.path.join(folder, "product"))
        if name and _read(os.path.join(folder, "bDeviceClass")) != "09":      # 09 = hub
            found.append({"group": "USB", "name": name, "maker": _read(os.path.join(folder, "manufacturer")), "bus": "USB"})
    for folder in glob.glob(os.path.join(root, "class/drm/card*-*")):
        if _read(os.path.join(folder, "status")) == "connected":
            found.append({"group": "Monitor", "name": os.path.basename(folder).split("-", 1)[1], "maker": "", "bus": ""})
    for folder in glob.glob(os.path.join(root, "block/*")):
        name = _read(os.path.join(folder, "device/model"))
        if name:
            found.append({"group": "Dischi", "name": name, "maker": "", "bus": ""})
    if root == "/sys":
        try:
            out = subprocess.run(["bluetoothctl", "devices", "Connected"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        for line in out.splitlines():
            fields = line.split(" ", 2)
            if len(fields) == 3 and fields[0] == "Device":
                found.append({"group": "Bluetooth", "name": fields[2], "maker": "", "bus": "Bluetooth"})
    return sorted(found, key=lambda d: (d["group"], d["name"].lower()))


def devices() -> dict:
    try:
        if sys.platform == "darwin":
            return {"devices": [], "error": "Elenco delle periferiche non disponibile su macOS."}
        if sys.platform != "win32":
            return {"devices": linux(), "error": ""}
        run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SCRIPT], capture_output=True,
                             encoding="utf-8", errors="replace", creationflags=NO_WINDOW, timeout=45)
        if run.returncode and not run.stdout.strip():
            return {"devices": [], "error": "Windows non ha restituito l'elenco dei dispositivi."}
        return {"devices": parse_windows(run.stdout), "error": ""}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"devices": [], "error": f"elenco non disponibile: {exc}"}
