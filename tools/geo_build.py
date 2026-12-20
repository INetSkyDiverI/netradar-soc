"""Prepara i dati della mappa: python tools/geo_build.py ne_50m_admin_0_countries.geojson dbip-country-lite.csv.gz

Fonti: Natural Earth (pubblico dominio) e DB-IP IP to Country Lite (CC BY 4.0, https://db-ip.com).
"""

import array
import csv
import gzip
import ipaddress
import json
import os
import struct
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netradar")


def world(source):
    countries = []
    with open(source, encoding="utf-8") as handle:
        for feature in json.load(handle)["features"]:
            info, shape = feature["properties"], feature["geometry"]
            if info.get("ADM0_A3") == "ATA":
                continue
            polygons = shape["coordinates"] if shape["type"] == "MultiPolygon" else [shape["coordinates"]]
            rings = []
            for polygon in polygons:
                points = []
                for lon, lat in polygon[0]:
                    point = (round(lon * 10), round(lat * 10))
                    if not points or points[-1] != point:
                        points.append(point)
                if len(points) >= 4:
                    rings.append([value for point in points for value in point])
            code = info.get("ISO_A2_EH") or ""
            countries.append({"c": code if len(code) == 2 else "", "n": info.get("NAME_IT") or info.get("NAME"),
                              "p": [round(info["LABEL_X"], 1), round(info["LABEL_Y"], 1)], "a": info.get("LABELRANK", 9), "r": rings})
    with open(os.path.join(ROOT, "web", "world.json"), "w", encoding="utf-8", newline="\n") as out:
        json.dump(countries, out, ensure_ascii=False, separators=(",", ":"))


def addresses(source):
    codes, tables = [], {4: (array.array("I"), array.array("H")), 6: (array.array("Q"), array.array("H"))}
    with gzip.open(source, "rt", encoding="ascii") as handle:
        for start, _end, code in csv.reader(handle):
            address = ipaddress.ip_address(start)
            if code not in codes:
                codes.append(code)
            country = codes.index(code)
            starts, index = tables[address.version]
            # Per IPv6 bastano i primi 64 bit: le assegnazioni non scendono sotto.
            key = int(address) if address.version == 4 else int(address) >> 64
            if starts and starts[-1] == key:
                index[-1] = country
            elif not index or index[-1] != country:
                starts.append(key)
                index.append(country)
    if sys.byteorder == "big":
        for pair in tables.values():
            for data in pair:
                data.byteswap()
    header = struct.pack("<4sIIH", b"NRG1", len(tables[4][0]), len(tables[6][0]), len(codes)) + "".join(codes).encode("ascii")
    body = b"".join(data.tobytes() for version in (4, 6) for data in tables[version])
    os.makedirs(os.path.join(ROOT, "data"), exist_ok=True)
    with open(os.path.join(ROOT, "data", "ipcountry.bin.gz"), "wb") as out:
        out.write(gzip.compress(header + body, 9, mtime=0))


if __name__ == "__main__":
    world(sys.argv[1])
    addresses(sys.argv[2])
