"""CPU e memoria del processo, connessioni attive."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time

from . import macos

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32)] + [
        (name, ctypes.c_size_t) for name in ("peak_ws", "ws", "peak_paged", "paged", "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")]


def memory_mb() -> float:
    if sys.platform == "win32":
        kernel = ctypes.WinDLL("kernel32")
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        kernel.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        counters = MemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
        return counters.ws / 1048576
    if sys.platform == "darwin":
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1048576      # byte: e' il picco
    try:
        with open("/proc/self/statm", encoding="ascii") as handle:
            return int(handle.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1048576
    except (OSError, ValueError, IndexError):
        return 0.0


class CpuMeter:
    """Percentuale di CPU del processo rispetto a tutti i core."""

    def __init__(self):
        self.cores = os.cpu_count() or 1
        self.last = (time.monotonic(), time.process_time())

    def read(self) -> float:
        now, used = time.monotonic(), time.process_time()
        wall = now - self.last[0]
        percent = 100.0 * (used - self.last[1]) / wall / self.cores if wall > 0 else 0.0
        self.last = (now, used)
        return round(percent, 1)


def connections() -> list[dict]:
    """Connessioni TCP stabilite; "incoming" se arrivano su una porta che questo computer tiene in ascolto."""
    try:
        if sys.platform == "win32":
            out = subprocess.run(["netstat", "-a", "-n", "-o"], capture_output=True, text=True, errors="replace",
                                 creationflags=NO_WINDOW, timeout=10).stdout
            result, listening = [], set()
            for line in out.splitlines():
                fields = line.split()
                if len(fields) < 5 or fields[0] != "TCP":
                    continue
                if fields[2] in ("0.0.0.0:0", "[::]:0"):          # in ascolto, qualunque sia la lingua
                    listening.add(fields[1].rsplit(":", 1)[1])
                elif len(fields) == 5 and fields[3].upper() in ("ESTABLISHED", "STABILITA"):
                    result.append({"local": fields[1], "remote": fields[2], "pid": fields[4]})
            return _mark(result, listening)
        if sys.platform == "darwin":
            return _mark(*macos.tcp_connections())
        result, listening = [], set()
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            with open(path, encoding="ascii") as handle:
                for line in handle.readlines()[1:]:
                    fields = line.split()
                    if fields[3] == "0A":
                        listening.add(str(int(fields[1].split(":")[1], 16)))
                    elif fields[3] == "01":
                        result.append({"local": _endpoint(fields[1]), "remote": _endpoint(fields[2]), "pid": ""})
        return _mark(result, listening)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return []


def _mark(rows: list, listening: set) -> list:
    for row in rows:
        row["incoming"] = row["local"].rsplit(":", 1)[1] in listening
    return rows


def _endpoint(text: str) -> str:
    import socket
    address, port = text.split(":")
    raw = bytes.fromhex(address)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    family = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
    return f"{socket.inet_ntop(family, raw)}:{int(port, 16)}"
