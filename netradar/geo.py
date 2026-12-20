"""Paese di un indirizzo IP, da un database locale (DB-IP Lite, CC BY 4.0): nessuna richiesta in rete."""

from __future__ import annotations

import array
import bisect
import gzip
import ipaddress
import logging
import os
import struct
import sys
import threading

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "ipcountry.bin.gz")
_tables = None
_lock = threading.Lock()


def _load(path: str = PATH) -> dict:
    with open(path, "rb") as handle:
        data = gzip.decompress(handle.read())
    magic, count4, count6, codes = struct.unpack_from("<4sIIH", data)
    if magic != b"NRG1":
        raise ValueError("database paesi non valido")
    offset = struct.calcsize("<4sIIH")
    names = [data[offset + i * 2:offset + i * 2 + 2].decode("ascii") for i in range(codes)]
    offset += codes * 2
    tables = {}
    for version, typecode, count in ((4, "I", count4), (6, "Q", count6)):
        starts, index = array.array(typecode), array.array("H")
        for values in (starts, index):
            size = count * values.itemsize
            values.frombytes(data[offset:offset + size])
            offset += size
            if sys.byteorder == "big":
                values.byteswap()
        tables[version] = (starts, index, names)
    return tables


def public(ip: str):
    """L'indirizzo, se e' instradabile su Internet; altrimenti None (rete locale, loopback, multicast)."""
    try:
        address = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    return address if address.is_global and not address.is_multicast else None


def country(ip: str) -> str:
    """Codice ISO del paese in cui risulta registrato l'indirizzo, o "" se non si sa."""
    global _tables
    address = public(ip)
    if address is None:
        return ""
    with _lock:
        if _tables is None:
            try:
                _tables = _load()
            except (OSError, ValueError, struct.error) as exc:
                logging.getLogger("netradar").warning("database paesi non disponibile: %s", exc)
                _tables = {}
    if not _tables:
        return ""
    starts, index, names = _tables[address.version]
    position = bisect.bisect_right(starts, int(address) if address.version == 4 else int(address) >> 64) - 1
    code = names[index[position]] if position >= 0 else ""
    return "" if code == "ZZ" else code
