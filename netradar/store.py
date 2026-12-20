"""Archivio locale SQLite: eventi, host, reti Wi-Fi, statistiche, configurazioni versionate."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
import time

from . import catalog

from .catalog import TOP_ATTACKS

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id TEXT PRIMARY KEY, kind TEXT, name TEXT, category TEXT, src TEXT, dst TEXT, sport INT, dport INT, proto TEXT,
  first_seen REAL, last_seen REAL, count INT, packets INT, risk INT, severity TEXT, certainty TEXT, reason TEXT,
  mitigation TEXT, evidence TEXT, ports TEXT, related TEXT, false_positive INT DEFAULT 0, source TEXT DEFAULT 'live');
CREATE INDEX IF NOT EXISTS events_time ON events(last_seen);
CREATE INDEX IF NOT EXISTS events_src ON events(src);
CREATE TABLE IF NOT EXISTS history(event_id TEXT, ts REAL, risk INT, packets INT, evidence TEXT);
CREATE INDEX IF NOT EXISTS history_event ON history(event_id);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, event_id TEXT, ts REAL, text TEXT);
CREATE TABLE IF NOT EXISTS suppressions(kind TEXT, src TEXT, dst TEXT, ts REAL, PRIMARY KEY(kind, src, dst));
CREATE TABLE IF NOT EXISTS hosts(ip TEXT PRIMARY KEY, mac TEXT, name TEXT, type TEXT, vendor TEXT, ports TEXT,
  first_seen REAL, last_seen REAL, latency INT);
CREATE TABLE IF NOT EXISTS wifi(bssid TEXT PRIMARY KEY, ssid TEXT, rssi INT, quality INT, frequency INT, channel INT,
  band TEXT, security TEXT, first_seen REAL, last_seen REAL, sightings INT, captive TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS stats(ts REAL PRIMARY KEY, pps REAL, bytes_in REAL, bytes_out REAL, connections INT,
  events INT, risk INT, cpu REAL, memory REAL, drops INT);
CREATE TABLE IF NOT EXISTS config_versions(version INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, note TEXT, rules TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""

EVENT_COLUMNS = ["id", "kind", "name", "category", "src", "dst", "sport", "dport", "proto", "first_seen", "last_seen",
                 "count", "packets", "risk", "severity", "certainty", "reason", "mitigation", "evidence", "ports",
                 "related", "false_positive", "source"]
JSON_COLUMNS = ("evidence", "ports", "related")


def csv_safe(value) -> str:
    """Nomi e SSID arrivano dalla rete: niente formule nei fogli di calcolo."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(rows: list[dict], columns: list[str]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([csv_safe(" ".join(map(str, row[c])) if isinstance(row.get(c), list) else row.get(c)) for c in columns])
    return out.getvalue()


class Store:
    def __init__(self, path: str):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)

    def close(self):
        with self.lock:
            self.db.commit()
            self.db.close()

    def _query(self, sql, parameters=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, parameters).fetchall()]

    def _execute(self, sql, parameters=()):
        with self.lock, self.db:
            return self.db.execute(sql, parameters)

    # ------------------------------------------------------------- eventi

    def save_events(self, events: list[dict], source: str = "live"):
        with self.lock, self.db:
            for event in events:
                row = dict(event, source=source)
                for column in JSON_COLUMNS:
                    row[column] = json.dumps(row.get(column, []))
                row["false_positive"] = int(row.get("false_positive", False))
                previous = self.db.execute("SELECT risk, ts FROM history WHERE event_id=? ORDER BY ts DESC LIMIT 1",
                                           (row["id"],)).fetchone()
                self.db.execute(
                    f"INSERT INTO events({','.join(EVENT_COLUMNS)}) VALUES({','.join('?' * len(EVENT_COLUMNS))}) "
                    "ON CONFLICT(id) DO UPDATE SET " + ",".join(f"{c}=excluded.{c}" for c in EVENT_COLUMNS
                                                                 if c not in ("id", "first_seen", "false_positive")),
                    [row.get(c) for c in EVENT_COLUMNS])
                if previous is None or row["risk"] != previous["risk"] or row["last_seen"] - previous["ts"] >= 30:
                    self.db.execute("INSERT INTO history VALUES(?,?,?,?,?)",
                                    (row["id"], row["last_seen"], row["risk"], row["packets"], row["evidence"]))

    @staticmethod
    def _decode(row):
        for column in JSON_COLUMNS:
            row[column] = json.loads(row[column] or "[]")
        row["false_positive"] = bool(row["false_positive"])
        return row

    def events(self, *, search="", category="", severity="", since=0.0, until=0.0, include_false=True, limit=300):
        clauses, parameters = [], []
        if search:
            clauses.append("(name LIKE ? OR src LIKE ? OR dst LIKE ? OR reason LIKE ? OR evidence LIKE ? OR proto LIKE ?)")
            parameters += [f"%{search}%"] * 6
        if category:
            clauses.append("category=?")
            parameters.append(category)
        if severity in catalog.SEVERITIES:
            wanted = catalog.SEVERITIES[catalog.SEVERITIES.index(severity):]
            clauses.append(f"severity IN ({','.join('?' * len(wanted))})")
            parameters += wanted
        if since:
            clauses.append("last_seen>=?")
            parameters.append(since)
        if until:
            clauses.append("first_seen<=?")
            parameters.append(until)
        if not include_false:
            clauses.append("false_positive=0")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self._query(f"SELECT * FROM events{where} ORDER BY last_seen DESC LIMIT ?", parameters + [min(limit, 5000)])
        return [self._decode(r) for r in rows]

    def event(self, event_id: str):
        rows = self._query("SELECT * FROM events WHERE id=?", (event_id,))
        if not rows:
            return None
        event = self._decode(rows[0])
        event["history"] = self._query("SELECT ts, risk, packets FROM history WHERE event_id=? ORDER BY ts DESC LIMIT 60", (event_id,))
        event["notes"] = self._query("SELECT ts, text FROM notes WHERE event_id=? ORDER BY ts", (event_id,))
        related = event["related"]
        others = self._query(f"SELECT id, name, severity, risk, last_seen, src, dst FROM events WHERE (src=? AND src<>'' AND id<>?)"
                             f" OR id IN ({','.join('?' * len(related)) or 'NULL'}) ORDER BY last_seen DESC LIMIT 15",
                             [event["src"], event_id] + related)
        event["correlated"] = others
        event["frequency"] = self._query("SELECT COUNT(*) AS n FROM events WHERE kind=? AND src=? AND last_seen>?",
                                         (event["kind"], event["src"], time.time() - 86400))[0]["n"]
        return event

    def add_note(self, event_id: str, text: str):
        self._execute("INSERT INTO notes(event_id, ts, text) VALUES(?,?,?)", (event_id, time.time(), text[:2000]))

    def mark_false_positive(self, event_id: str, value: bool):
        rows = self._query("SELECT kind, src, dst FROM events WHERE id=?", (event_id,))
        if not rows:
            return None
        key = (rows[0]["kind"], rows[0]["src"], rows[0]["dst"])
        self._execute("UPDATE events SET false_positive=? WHERE kind=? AND src=? AND dst=?", (int(value), *key))
        if value:
            self._execute("INSERT OR REPLACE INTO suppressions VALUES(?,?,?,?)", (*key, time.time()))
        else:
            self._execute("DELETE FROM suppressions WHERE kind=? AND src=? AND dst=?", key)
        return key

    def suppressions(self):
        return {(r["kind"], r["src"], r["dst"]) for r in self._query("SELECT * FROM suppressions")}

    def summary(self, since: float):
        rows = self._query("SELECT kind, category, severity, COUNT(*) AS n FROM events WHERE last_seen>? AND false_positive=0 "
                           "AND source='live' GROUP BY kind, category, severity", (since,))
        out = {"nmap": 0, "ssh": 0, "anomaly": 0, "dos": 0, "critical": 0, "total": 0, "by_severity": {}}
        for row in rows:
            if row["category"] in out:
                out[row["category"]] += row["n"]
            if row["severity"] == "CRITICAL":
                out["critical"] += row["n"]
            out["total"] += row["n"]
            out["by_severity"][row["severity"]] = out["by_severity"].get(row["severity"], 0) + row["n"]
        out["suspicious_ips"] = [r["src"] for r in self._query(
            "SELECT src, MAX(risk) AS r FROM events WHERE last_seen>? AND false_positive=0 AND src<>'' AND risk>=40 "
            "AND source='live' GROUP BY src ORDER BY r DESC LIMIT 50", (since,))]
        return out

    def attack_trend(self, since: float, now: float, buckets: int = 24, after: float = 0.0) -> dict:
        """Andamento di ciascuno dei dieci attacchi: in ogni intervallo, quanti erano in corso.
        Escluse le attivita' informative (quelle di questo PC)."""
        step = max(1.0, (now - since) / buckets)
        attacks = [{"name": name, "about": about, "count": 0, "last": 0, "id": "", "series": [0] * buckets}
                   for name, about, _ in TOP_ATTACKS]
        group = {kind: attacks[i] for i, (_, _, kinds) in enumerate(TOP_ATTACKS) for kind in kinds}
        other = 0
        for row in self._query("SELECT id, kind, first_seen, last_seen FROM events WHERE last_seen>? AND first_seen<=? "
                               "AND false_positive=0 AND source='live' AND severity NOT IN ('NORMAL','INFORMATION') "
                               "ORDER BY last_seen", (max(since, after), now)):
            attack = group.get(row["kind"])
            if attack is None:
                other += 1
                continue
            first = max(0, int(((row["first_seen"] or row["last_seen"]) - since) // step))
            last = min(buckets - 1, int((row["last_seen"] - since) // step))
            for i in range(min(first, last), last + 1):
                attack["series"][i] += 1
            attack["count"], attack["last"], attack["id"] = attack["count"] + 1, row["last_seen"], row["id"]
        return {"ts": [since + (i + 1) * step for i in range(buckets)], "attacks": attacks, "other": other}

    # ------------------------------------------------------------- host, wifi, statistiche

    def save_host(self, host: dict):
        now = time.time()
        self._execute(
            "INSERT INTO hosts VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET mac=excluded.mac, name=excluded.name,"
            " type=excluded.type, vendor=excluded.vendor, ports=excluded.ports, last_seen=excluded.last_seen, latency=excluded.latency",
            (host["ip"], host["mac"], host["name"], host["type"], host["vendor"], json.dumps(host["ports"]), now, now, host["latency"]))

    def hosts(self):
        rows = self._query("SELECT * FROM hosts ORDER BY last_seen DESC LIMIT 2048")
        for row in rows:
            row["ports"] = json.loads(row["ports"] or "[]")
        return rows

    def save_wifi(self, network: dict) -> bool:
        """Aggiorna per BSSID (niente duplicati). True se il BSSID e' nuovo."""
        now = time.time()
        with self.lock, self.db:
            is_new = self.db.execute("SELECT 1 FROM wifi WHERE bssid=?", (network["bssid"],)).fetchone() is None
            self.db.execute(
                "INSERT INTO wifi(bssid,ssid,rssi,quality,frequency,channel,band,security,first_seen,last_seen,sightings) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,1) ON CONFLICT(bssid) DO UPDATE SET ssid=excluded.ssid, rssi=excluded.rssi,"
                " quality=excluded.quality, frequency=excluded.frequency, channel=excluded.channel, band=excluded.band,"
                " security=excluded.security, last_seen=excluded.last_seen, sightings=sightings+1",
                (network["bssid"], network["ssid"], network["rssi"], network["quality"], network["frequency"],
                 network["channel"], network["band"], network["security"], now, now))
        return is_new

    def wifi_networks(self, limit=1000):
        return self._query("SELECT * FROM wifi ORDER BY last_seen DESC, rssi DESC LIMIT ?", (limit,))

    def set_captive(self, ssid: str, value: str):
        self._execute("UPDATE wifi SET captive=? WHERE ssid=?", (value, ssid))

    def save_stats(self, row: dict):
        columns = ["ts", "pps", "bytes_in", "bytes_out", "connections", "events", "risk", "cpu", "memory", "drops"]
        self._execute(f"INSERT OR REPLACE INTO stats VALUES({','.join('?' * len(columns))})", [row[c] for c in columns])

    def stats(self, since: float, points: int = 240):
        step = max(1.0, (time.time() - since) / points)
        return self._query(
            "SELECT MIN(ts) AS ts, AVG(pps) AS pps, AVG(bytes_in) AS bytes_in, AVG(bytes_out) AS bytes_out,"
            " MAX(connections) AS connections, MAX(events) AS events, MAX(risk) AS risk, AVG(cpu) AS cpu,"
            " AVG(memory) AS memory, MAX(drops) AS drops FROM stats WHERE ts>? GROUP BY CAST(ts/? AS INT) ORDER BY ts",
            (since, step))

    # ------------------------------------------------------------- configurazione

    def get(self, key, default=None):
        rows = self._query("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def put(self, key, value):
        self._execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, json.dumps(value)))

    def save_rules(self, rules: dict, note: str) -> int:
        return self._execute("INSERT INTO config_versions(ts, note, rules) VALUES(?,?,?)",
                             (time.time(), note[:200], json.dumps(rules))).lastrowid

    def rules(self, version: int = 0):
        sql = "SELECT * FROM config_versions " + ("WHERE version=?" if version else "ORDER BY version DESC LIMIT 1")
        rows = self._query(sql, (version,) if version else ())
        return catalog.validate_rules(json.loads(rows[0]["rules"])) if rows else dict(catalog.DEFAULT_RULES)

    def rule_versions(self):
        return self._query("SELECT version, ts, note FROM config_versions ORDER BY version DESC LIMIT 50")

    def apply_retention(self, days: int):
        limit = time.time() - max(1, days) * 86400
        with self.lock, self.db:
            self.db.execute("DELETE FROM events WHERE last_seen<?", (limit,))
            self.db.execute("DELETE FROM history WHERE ts<?", (limit,))
            self.db.execute("DELETE FROM notes WHERE event_id NOT IN (SELECT id FROM events)")
            self.db.execute("DELETE FROM stats WHERE ts<?", (max(limit, time.time() - 7 * 86400),))
            self.db.execute("DELETE FROM wifi WHERE last_seen<?", (limit,))
            self.db.execute("DELETE FROM hosts WHERE last_seen<?", (limit,))
