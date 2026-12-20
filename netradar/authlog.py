"""Lettura dei log di autenticazione SSH (solo lettura, con i permessi dell'utente)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime

# Ancorate alla fine riga: il nome utente e' scelto da chi attacca e potrebbe contenere "from <ip>".
FAILED = re.compile(r"(?:Failed (?:password|publickey|keyboard-interactive(?:/pam)?|none) for (?:invalid user )?)(.*) "
                    r"from ([0-9a-fA-F.:]+) port \d+(?: ssh2?(?:: .*)?)?\s*$")
ACCEPTED = re.compile(r"(?:Accepted \S+ for )(.*) from ([0-9a-fA-F.:]+) port \d+(?: ssh2?(?:: .*)?)?\s*$")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def parse_line(line: str):
    """Ritorna (ok, utente, ip) oppure None. Accetta solo righe scritte da sshd."""
    if "sshd" not in line:
        return None
    message = line.split(": ", 1)[-1]
    if message.startswith("sshd") and ": " in message:
        message = message.split(": ", 1)[1]
    for pattern, ok in ((FAILED, False), (ACCEPTED, True)):
        match = pattern.match(message)
        if match:
            return ok, match.group(1)[:64], match.group(2)
    return None


def parse_timestamp(line: str, now: float) -> float:
    head = line.split(" ", 1)[0]
    try:
        return datetime.fromisoformat(head).timestamp()
    except ValueError:
        pass
    try:  # formato syslog "Dec 19 10:00:00"
        year = datetime.fromtimestamp(now).year
        stamp = datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S").timestamp()
        return stamp if stamp <= now + 86400 else datetime.strptime(f"{year - 1} {line[:15]}", "%Y %b %d %H:%M:%S").timestamp()
    except ValueError:
        return now


class AuthLog:
    def __init__(self, callback, path: str = ""):
        self.callback = callback            # (ts, ok, utente, ip)
        self.path = path
        self.state = "non disponibile"
        self.detail = ""
        self.lines = 0
        self._stop = threading.Event()
        self._process = None

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()
        if self._process:
            self._process.terminate()

    def _handle(self, line: str):
        parsed = parse_line(line)
        if parsed:
            self.lines += 1
            now = time.time()
            self.callback(parse_timestamp(line, now), *parsed)

    def _run(self):
        try:
            if self.path:
                self._tail(self.path)
            elif sys.platform == "win32":
                self._windows()
            elif sys.platform == "darwin":
                self._macos()
            elif os.access("/var/log/auth.log", os.R_OK):
                self._tail("/var/log/auth.log")
            elif shutil.which("journalctl"):
                self._journal()
            elif os.path.exists("/etc/slackware-version") and os.access("/var/log/messages", os.R_OK):
                self._tail("/var/log/messages")
            elif os.access("/var/log/secure", os.R_OK):
                self._tail("/var/log/secure")
            else:
                self.detail = "Nessun log SSH leggibile."
        except OSError as exc:
            self.state, self.detail = "errore", str(exc)

    def _tail(self, path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            self.state, self.detail = "attivo", path
            handle.seek(0, os.SEEK_END)
            while not self._stop.wait(1.0):
                if os.path.getsize(path) < handle.tell():
                    handle.seek(0)          # rotazione del log
                for line in handle.readlines():
                    self._handle(line.rstrip("\n"))

    def _journal(self):
        self._process = subprocess.Popen(
            ["journalctl", "-f", "-n", "0", "-o", "short-iso", "_COMM=sshd", "+", "_COMM=sshd-session"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        self.state, self.detail = "attivo", "journalctl (servono i gruppi adm o systemd-journal)"
        for line in self._process.stdout:
            self._handle(line.rstrip("\n"))
            if self._stop.is_set():
                break
        if not self._stop.is_set():
            self.state, self.detail = "non disponibile", "journalctl terminato"

    def _macos(self):
        """macOS tiene i messaggi di sshd nel registro unificato."""
        self._process = subprocess.Popen(
            ["/usr/bin/log", "stream", "--style", "syslog", "--predicate", 'process == "sshd" OR process == "sshd-session"'],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        self.state, self.detail = "attivo", "Registro unificato di macOS"
        for line in self._process.stdout:
            parsed = parse_line(line.rstrip("\n"))
            if parsed:
                self.lines += 1
                self.callback(time.time(), *parsed)         # flusso dal vivo: l'ora e' adesso
            if self._stop.is_set():
                break
        if not self._stop.is_set():
            self.state, self.detail = "non disponibile", "log stream terminato"

    def _windows(self):
        """OpenSSH Server per Windows scrive nel registro eventi OpenSSH/Operational."""
        command = ["wevtutil", "qe", "OpenSSH/Operational", "/c:200", "/rd:true", "/f:xml"]
        seen, first = set(), True
        while not self._stop.is_set():
            result = subprocess.run(command, capture_output=True, text=True, errors="replace", creationflags=NO_WINDOW, timeout=20)
            if result.returncode != 0:
                self.detail = "OpenSSH Server non installato o registro non leggibile."
                return
            self.state, self.detail = "attivo", "Registro eventi OpenSSH/Operational"
            for block in reversed(result.stdout.split("</Event>")):
                record = re.search(r"<EventRecordID>(\d+)</EventRecordID>", block)
                payload = re.search(r"Name=['\"]payload['\"]>([^<]+)<", block)
                when = re.search(r"SystemTime=['\"]([0-9T:\-]+)", block)
                if not record or not payload or record.group(1) in seen:
                    continue
                seen.add(record.group(1))
                if first:
                    continue
                stamp = datetime.fromisoformat(when.group(1) + "+00:00").timestamp() if when else time.time()
                parsed = parse_line("sshd: " + payload.group(1).strip())
                if parsed:
                    self.lines += 1
                    self.callback(stamp, *parsed)
            first = False
            self._stop.wait(10)
