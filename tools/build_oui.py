"""Crea netradar/data/oui.tsv.gz dal registro pubblico IEEE (oui.csv, blocchi MA-L).

Uso:  python tools/build_oui.py <oui.csv>
Il file si scarica da https://standards-oui.ieee.org/oui/oui.csv ; ogni riga prodotta e' "AABBCC<TAB>Produttore".
"""

import csv
import gzip
import os
import re
import sys

SUFFIX = re.compile(r"[\s,]+(co\.?,?\s*ltd\.?|ltd\.?|limited|inc\.?|incorporated|llc|l\.l\.c\.|gmbh|corp\.?|corporation|company|co\.?|"
                    r"s\.?p\.?a\.?|s\.?r\.?l\.?|s\.?a\.?|a\.?s\.?|b\.?v\.?|ag|oy|ab|pte\.?|plc|kg|pty|sdn\.?\s*bhd\.?)\.?$", re.I)


def short(name: str) -> str:
    name = re.sub(r"\s+", " ", name.replace("\t", " ")).strip().strip(",")
    for _ in range(4):
        trimmed = SUFFIX.sub("", name).strip(" ,.")
        if not trimmed or trimmed == name:
            break
        name = trimmed
    return name[:40]


def main(source: str):
    table = {}
    with open(source, encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            if len(row) >= 3 and row[0] == "MA-L" and re.fullmatch(r"[0-9A-F]{6}", row[1]):
                table[row[1]] = short(row[2]) or row[2][:40]
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netradar", "data", "oui.tsv.gz")
    text = "".join(f"{key}\t{value}\n" for key, value in sorted(table.items()))
    with open(target, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=9, mtime=0) as out:
        out.write(text.encode("utf-8"))
    print(len(table), "produttori ->", os.path.normpath(target), os.path.getsize(target), "byte")


if __name__ == "__main__":
    main(sys.argv[1])
