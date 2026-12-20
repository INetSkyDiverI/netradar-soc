"""Accesso da altri dispositivi: password, blocco dei tentativi e certificato HTTPS."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import ssl
import subprocess
import threading
import time

MIN_LENGTH = 10
MAX_FAILURES, LOCK_SECONDS = 5, 300


def _digest(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 300_000)


def set_password(data_dir: str, password: str):
    if len(password) < MIN_LENGTH:
        raise ValueError(f"la password deve avere almeno {MIN_LENGTH} caratteri")
    salt = secrets.token_bytes(16)
    descriptor = os.open(os.path.join(data_dir, "remote.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"salt": salt.hex(), "hash": _digest(password, salt).hex()}, handle)


class Login:
    """Verifica la password; dopo troppi errori l'indirizzo resta bloccato per qualche minuto."""

    def __init__(self, data_dir: str, clock=time.monotonic):
        with open(os.path.join(data_dir, "remote.json"), encoding="utf-8") as handle:
            stored = json.load(handle)
        self.salt, self.hash = bytes.fromhex(stored["salt"]), bytes.fromhex(stored["hash"])
        self.clock, self.failures, self.lock = clock, {}, threading.Lock()

    def check(self, address: str, password: str) -> str:
        """Ritorna "ok", "errata" oppure "bloccato"."""
        with self.lock:          # una verifica alla volta: rallenta anche i tentativi in parallelo
            now = self.clock()
            count, last = self.failures.get(address, (0, now))
            if count >= MAX_FAILURES and now - last < LOCK_SECONDS:
                return "bloccato"
            if hmac.compare_digest(_digest(password, self.salt), self.hash):
                self.failures.pop(address, None)
                return "ok"
            if len(self.failures) > 4096:
                self.failures.clear()
            self.failures[address] = (1 if count >= MAX_FAILURES else count + 1, now)
            return "errata"


def tls_context(data_dir: str) -> ssl.SSLContext:
    """Certificato autofirmato creato al primo avvio con openssl."""
    certificate, key = os.path.join(data_dir, "remote-cert.pem"), os.path.join(data_dir, "remote-key.pem")
    if not (os.path.exists(certificate) and os.path.exists(key)):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825", "-subj", "/CN=NetRADAR",
                        "-keyout", key, "-out", certificate], check=True, capture_output=True, timeout=120)
        os.chmod(key, 0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    return context
