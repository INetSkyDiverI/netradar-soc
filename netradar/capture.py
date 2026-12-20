"""Cattura passiva: Npcap su Windows, AF_PACKET su Linux, e lettura di file pcap/pcapng."""

from __future__ import annotations

import ctypes
import os
import queue
import socket
import struct
import sys
import threading
import time

from . import packets

QUEUE_LIMIT = 40000


class Sensor:
    """Stato di una sorgente di cattura."""

    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.state = "avvio"
        self.error = ""
        self.received = 0
        self.kernel_drops = 0
        self.linktype = packets.DLT_EN10MB

    def as_dict(self):
        return {"name": self.description or self.name, "state": self.state, "error": self.error,
                "received": self.received, "drops": self.kernel_drops}


class Capture:
    def __init__(self):
        self.queue: queue.Queue = queue.Queue(QUEUE_LIMIT)
        self.sensors: list[Sensor] = []
        self.queue_drops = 0
        self.error = ""
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self, only: str = ""):
        self._stop.clear()
        self.sensors, self.error = [], ""
        try:
            if sys.platform == "win32":
                self._start_pcap(only, load_npcap(), "Npcap non installato: installalo da npcap.com per analizzare il traffico.")
            elif sys.platform == "darwin":
                self._start_pcap(only, load_libpcap(), "libpcap non trovata.")
                if self.sensors:      # su macOS la cattura richiede i privilegi: si dice subito come ottenerli
                    self.error = "" if os.geteuid() == 0 else "Per la cattura avvia con 'Avvia con cattura.command' (chiede la password)."
            elif sys.platform.startswith("linux"):
                self._start_af_packet(only)
            else:
                self.error = "Cattura non supportata su questo sistema."
        except OSError as exc:
            self.error = str(exc)

    def stop(self):
        self._stop.set()
        for thread in self._threads:
            thread.join(2.0)
        self._threads = []
        for sensor in self.sensors:
            sensor.state = "fermo"

    def _push(self, sensor, data, ts, linktype=None):
        sensor.received += 1
        try:
            self.queue.put_nowait((data, ts, sensor.linktype if linktype is None else linktype))
        except queue.Full:
            self.queue_drops += 1

    def _spawn(self, target, *args):
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._threads.append(thread)
        thread.start()

    @property
    def drops(self):
        return self.queue_drops + sum(s.kernel_drops for s in self.sensors)

    # ------------------------------------------------------- Windows e macOS (pcap)

    def _start_pcap(self, only, lib, missing):
        if lib is None:
            self.error = missing
            return
        for name, description in list_npcap_devices(lib):
            if only and only.lower() not in (name + " " + description).lower():
                continue
            if not only and ("WAN Miniport" in description or "Wi-Fi Direct" in description):
                continue
            # interfacce interne di macOS (AirDrop, pacchetti di diagnostica) che duplicano o non servono
            if not only and sys.platform == "darwin" and name.startswith(("awdl", "llw", "ap", "pktap", "anpi", "gif", "stf")):
                continue
            sensor = Sensor(name, description)
            self.sensors.append(sensor)
            self._spawn(self._npcap_loop, lib, sensor)
        if not self.sensors:
            self.error = "Nessuna interfaccia di cattura trovata."

    def _npcap_loop(self, lib, sensor):
        error = ctypes.create_string_buffer(256)
        promiscuous = 0 if "Loopback" in sensor.description else 1
        handle = open_live(lib, sensor.name, promiscuous, error)
        if not handle:
            sensor.state, sensor.error = "errore", error.value.decode(errors="replace")
            return
        linktype = lib.pcap_datalink(handle)
        # su macOS il "raw IP" (VPN) ha il numero 12 invece di 101
        sensor.linktype = packets.DLT_RAW if sys.platform == "darwin" and linktype == 12 else linktype
        sensor.state = "attivo"
        header = ctypes.POINTER(PcapHeader)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        stats = PcapStat()
        last_stats = 0.0
        try:
            while not self._stop.is_set():
                result = lib.pcap_next_ex(handle, ctypes.byref(header), ctypes.byref(data))
                if result == 1:
                    info = header.contents
                    self._push(sensor, ctypes.string_at(data, info.caplen), info.sec + info.usec / 1e6)
                elif result < 0:
                    sensor.state, sensor.error = "errore", "lettura interrotta (interfaccia rimossa?)"
                    break
                now = time.monotonic()
                if now - last_stats > 2:
                    last_stats = now
                    if lib.pcap_stats(handle, ctypes.byref(stats)) == 0:
                        sensor.kernel_drops = stats.drop + stats.ifdrop
        finally:
            lib.pcap_close(handle)

    # ------------------------------------------------------------------ Linux

    def _start_af_packet(self, only):
        sensor = Sensor(only or "any", "tutte le interfacce" if not only else only)
        self.sensors.append(sensor)
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            if only:
                sock.bind((only, 0))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        except PermissionError:
            sensor.state = "errore"
            sensor.error = self.error = "Servono privilegi di cattura: avvia con sudo o CAP_NET_RAW."
            return
        sock.settimeout(0.5)
        self._spawn(self._af_packet_loop, sock, sensor)

    def _af_packet_loop(self, sock, sensor):
        sensor.state = "attivo"
        last_stats = time.monotonic()
        with sock:
            while not self._stop.is_set():
                try:
                    data, address = sock.recvfrom(65535)
                except socket.timeout:
                    data = None
                except OSError as exc:
                    sensor.state, sensor.error = "errore", str(exc)
                    return
                if data:
                    # Sul loopback Linux ogni pacchetto compare due volte.
                    if not (address[0] == "lo" and address[2] == 4):
                        # VPN e tunnel (hatype diverso da Ethernet e loopback) non hanno intestazione Ethernet.
                        raw = None if address[3] in (1, 772) else packets.DLT_RAW
                        self._push(sensor, data, time.time(), raw)
                if time.monotonic() - last_stats > 2:
                    last_stats = time.monotonic()
                    try:  # PACKET_STATISTICS (azzerate a ogni lettura)
                        _, dropped = struct.unpack("II", sock.getsockopt(263, 6, 8))
                        sensor.kernel_drops += dropped
                    except OSError:
                        pass


# ---------------------------------------------------------------------- Npcap

class PcapHeader(ctypes.Structure):
    # struct timeval: due long su Windows; su macOS i microsecondi sono un int seguito da 4 byte di riempimento
    _fields_ = [("sec", ctypes.c_long)] + (
        [("usec", ctypes.c_int32), ("_pad", ctypes.c_int32)] if sys.platform == "darwin" else [("usec", ctypes.c_long)]
    ) + [("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


class PcapStat(ctypes.Structure):
    _fields_ = [("recv", ctypes.c_uint), ("drop", ctypes.c_uint), ("ifdrop", ctypes.c_uint)]


class PcapIf(ctypes.Structure):
    pass


PcapIf._fields_ = [("next", ctypes.POINTER(PcapIf)), ("name", ctypes.c_char_p), ("description", ctypes.c_char_p),
                   ("addresses", ctypes.c_void_p), ("flags", ctypes.c_uint)]


def load_npcap():
    folder = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "Npcap")
    path = os.path.join(folder, "wpcap.dll")
    if not os.path.exists(path):
        return None
    os.add_dll_directory(folder)
    return _bind(ctypes.CDLL(path))


def load_libpcap():
    """La libpcap di sistema di macOS (stesse funzioni di Npcap)."""
    try:
        return _bind(ctypes.CDLL("/usr/lib/libpcap.A.dylib"))
    except OSError:
        return None


def _bind(lib):
    handle = ctypes.c_void_p
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(PcapIf)), ctypes.c_char_p]
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(PcapIf)]
    lib.pcap_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_create.restype = handle
    for function in (lib.pcap_set_snaplen, lib.pcap_set_promisc, lib.pcap_set_timeout, lib.pcap_set_buffer_size):
        function.argtypes = [handle, ctypes.c_int]
    lib.pcap_activate.argtypes = [handle]
    lib.pcap_geterr.argtypes = [handle]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_datalink.argtypes = [handle]
    lib.pcap_next_ex.argtypes = [handle, ctypes.POINTER(ctypes.POINTER(PcapHeader)),
                                 ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    lib.pcap_stats.argtypes = [handle, ctypes.POINTER(PcapStat)]
    lib.pcap_close.argtypes = [handle]
    return lib


def open_live(lib, name, promiscuous, error):
    """Come pcap_open_live ma con 16 MB di buffer nel kernel, per assorbire le raffiche."""
    handle = lib.pcap_create(name.encode(), error)
    if not handle:
        return None
    lib.pcap_set_snaplen(handle, 65535)
    lib.pcap_set_promisc(handle, promiscuous)
    lib.pcap_set_timeout(handle, 200)
    lib.pcap_set_buffer_size(handle, 16 * 1024 * 1024)
    status = lib.pcap_activate(handle)
    if status < 0:
        error.value = (lib.pcap_geterr(handle) or b"attivazione non riuscita")[:250]
        lib.pcap_close(handle)
        return None
    return handle


def list_npcap_devices(lib):
    head = ctypes.POINTER(PcapIf)()
    error = ctypes.create_string_buffer(256)
    if lib.pcap_findalldevs(ctypes.byref(head), error) != 0:
        raise OSError(error.value.decode(errors="replace"))
    devices, node = [], head
    while node:
        item = node.contents
        devices.append((item.name.decode(errors="replace"), (item.description or b"").decode(errors="replace")))
        node = item.next
    lib.pcap_freealldevs(head)
    return devices


# ---------------------------------------------------------------------- file

def read_capture_file(path):
    """Genera (dati, timestamp, linktype) da un file pcap o pcapng."""
    with open(path, "rb") as handle:
        magic = handle.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(handle)
            return
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
                   b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if magic not in formats:
            raise ValueError("Il file non e' un pcap o pcapng.")
        order, scale = formats[magic]
        header = handle.read(20)
        if len(header) < 20:
            raise ValueError("File pcap troncato.")
        linktype = struct.unpack(order + "I", header[16:20])[0] & 0xFFFF
        while True:
            record = handle.read(16)
            if len(record) < 16:
                return
            seconds, fraction, captured, _ = struct.unpack(order + "IIII", record)
            if captured > 1 << 20:
                raise ValueError("Record pcap corrotto.")
            data = handle.read(captured)
            if len(data) < captured:
                return
            yield data, seconds + fraction / scale, linktype


def _read_pcapng(handle):
    handle.seek(0)
    order, interfaces = "<", []
    while True:
        head = handle.read(8)
        if len(head) < 8:
            return
        kind = struct.unpack(order + "I", head[:4])[0]
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            bom = handle.read(4)
            order = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            length = struct.unpack(order + "I", head[4:])[0]
            if length < 16 or length > 1 << 24:
                return
            handle.read(length - 12)
            interfaces = []
            continue
        length = struct.unpack(order + "I", head[4:])[0]
        if length < 12 or length > 1 << 24:
            return
        body = handle.read(length - 8)[:-4]
        if kind == 1 and len(body) >= 8:
            interfaces.append(struct.unpack(order + "H", body[:2])[0])
        elif kind == 6 and len(body) >= 20:
            index, high, low, captured, _ = struct.unpack(order + "IIIII", body[:20])
            if index < len(interfaces):
                yield body[20:20 + captured], ((high << 32) | low) / 1e6, interfaces[index]


def write_pcap(path, records, linktype=packets.DLT_EN10MB):
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for data, ts in records:
            handle.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(data), len(data)))
            handle.write(data)
